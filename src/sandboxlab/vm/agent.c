/*
 * agent.c — SandboxLab microVM agent (spec §8.1.3).
 *
 * Listens on virtio-vsock port 5252. For each connection it accepts ONE
 * exec request (JSON line), runs the program with the requested rlimits,
 * streams stdout/stderr as base64 JSON events, then reports the exit code
 * and the fs diff of /tmp/work.
 *
 * Protocol v1 (host → agent), one JSON line:
 *   {"cmd":"exec","argv_b64":"<NUL-packed argv>","limits":{"timeout_s":N,
 *    "memory_mb":N,"max_processes":N},
 *    "program_b64":"<optional: program bytes>","inputs_b64":...,
 *    "program_path_b64":"<optional: absolute path in an explicit 9p mount>"}
 * Program source: program_b64 written to /sandbox/<name>, the read-only input
 * disk at /inputs, or direct execution from program_path_b64. The last mode
 * transfers no program/input bytes over vsock and rejects every other source.
 *
 * The guest layout mirrors the bwrap sandbox (§8.3.1): the program and the
 * input files live in /sandbox (read-only from the program's point of
 * view) and the program runs with /work as its working directory — that is
 * the only writable area and the only one the fs diff covers.
 *
 * inputs_b64 is a binary blob, base64-encoded:
 *   magic 4 bytes "SLIN" | version 1 byte | count 4 bytes (little endian)
 *   then per entry: name_len 4 | name | size 8 | data
 *
 * Events (agent → host), one JSON line each:
 *   {"event":"stdout","data_b64":...} / {"event":"stderr","data_b64":...}
 *   {"event":"result","exit_code":N}
 *   {"event":"fs_diff","created":[{"path":..,"size":N,"sha256":..}]}
 *
 * Build: gcc -static -O2 -o agent agent.c
 * Self-tests: gcc -DAGENT_TEST -O2 -o agent-test agent.c && ./agent-test
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/statvfs.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/capability.h>
#include <linux/vm_sockets.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

#ifndef AF_VSOCK
#define AF_VSOCK 40
#endif

#define VSOCK_PORT 5252
#define MAX_LINE (40u * 1024u * 1024u)   /* 40 MB per JSON line */
#define MAX_ARGS 64
#ifndef WORK_DIR
#define WORK_DIR "/work"
#endif
#ifndef SANDBOX_DIR
#define SANDBOX_DIR "/sandbox"
#endif
#define SANDBOX_UID 65534
#define SANDBOX_GID 65534

/* ------------------------------------------------------------------ */
/* base64 decode (standard alphabet, ignores '=' padding)              */
static int b64_val(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}
static long b64_decode(const char *in, size_t n, unsigned char *out) {
    long o = 0;
    unsigned buf = 0;
    int bits = 0;
    for (size_t i = 0; i < n; i++) {
        int v = b64_val((unsigned char)in[i]);
        if (v < 0) continue;
        buf = (buf << 6) | (unsigned)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[o++] = (unsigned char)((buf >> bits) & 0xFF);
        }
    }
    return o;
}

/* ------------------------------------------------------------------ */
/* SHA-256 (FIPS 180-4, compact)                                       */
typedef struct { uint32_t h[8]; uint64_t len; unsigned char buf[64]; size_t n; } sha256_ctx;
static const uint32_t K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,
    0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
    0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,
    0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,
    0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
    0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,
    0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,
    0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
    0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define ROR(x,n) (((x)>>(n))|((x)<<(32-(n))))
static void sha256_block(sha256_ctx *c, const unsigned char *p) {
    uint32_t w[64], a,b,cc,d,e,f,g,h,t1,t2;
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[i*4] << 24) |
               ((uint32_t)p[i*4+1] << 16) |
               ((uint32_t)p[i*4+2] << 8) |
               (uint32_t)p[i*4+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i-15],7)^ROR(w[i-15],18)^(w[i-15]>>3);
        uint32_t s1 = ROR(w[i-2],17)^ROR(w[i-2],19)^(w[i-2]>>10);
        w[i] = w[i-16]+s0+w[i-7]+s1;
    }
    a=c->h[0];b=c->h[1];cc=c->h[2];d=c->h[3];e=c->h[4];f=c->h[5];g=c->h[6];h=c->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ROR(e,6)^ROR(e,11)^ROR(e,25);
        uint32_t ch = (e&f)^((~e)&g);
        t1 = h+S1+ch+K[i]+w[i];
        uint32_t S0 = ROR(a,2)^ROR(a,13)^ROR(a,22);
        uint32_t mj = (a&b)^(a&cc)^(b&cc);
        t2 = S0+mj;
        h=g;g=f;f=e;e=d+t1;d=cc;cc=b;b=a;a=t1+t2;
    }
    c->h[0]+=a;c->h[1]+=b;c->h[2]+=cc;c->h[3]+=d;
    c->h[4]+=e;c->h[5]+=f;c->h[6]+=g;c->h[7]+=h;
}
static void sha256_init(sha256_ctx *c) {
    static const uint32_t H0[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,
        0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    memcpy(c->h, H0, sizeof H0);
    c->len = 0; c->n = 0;
}
static void sha256_update(sha256_ctx *c, const void *data, size_t n) {
    const unsigned char *p = data;
    c->len += n;
    while (n) {
        size_t take = 64 - c->n; if (take > n) take = n;
        memcpy(c->buf + c->n, p, take);
        c->n += take; p += take; n -= take;
        if (c->n == 64) { sha256_block(c, c->buf); c->n = 0; }
    }
}
static void sha256_hex(sha256_ctx *c, char out[65]) {
    static const char *hx = "0123456789abcdef";
    /* 56..63 buffered bytes need TWO final blocks.  The old 72-byte tail
       overflowed exactly at those lengths and never hashed block two. */
    unsigned char tail[128];
    size_t n = c->n;
    size_t padded = n < 56 ? 64 : 128;
    memset(tail, 0, padded);
    memcpy(tail, c->buf, n);
    tail[n++] = 0x80;
    n = padded - 8;
    uint64_t bits = c->len * 8;
    for (int i = 7; i >= 0; i--) tail[n++] = (unsigned char)(bits >> (i*8));
    sha256_block(c, tail);
    if (padded == 128) sha256_block(c, tail + 64);
    for (int i = 0; i < 8; i++)
        for (int j = 7; j >= 0; j--)
            out[i*8 + (7-j)] = hx[(c->h[i] >> (j*4)) & 0xF];
    out[64] = 0;
}

/* ------------------------------------------------------------------ */
/* Minimal JSON helpers — flat schema WE control (host is trusted).    */
static const char *json_find(const char *json, const char *key) {
    char pat[64];
    snprintf(pat, sizeof pat, "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return NULL;
    p += strlen(pat);
    while (*p == ' ' || *p == ':') p++;
    return p;
}
__attribute__((used)) static int json_str(const char *json, const char *key,
                    char *out, size_t cap) {
    const char *p = json_find(json, key);
    if (!p || *p != '"') return -1;
    p++;
    size_t o = 0;
    while (*p && *p != '"') {
        if (*p == '\\' && p[1]) { p++; out[o++] = *p++; }
        else out[o++] = *p++;
        if (o + 1 >= cap) return -1;
    }
    out[o] = 0;
    return 0;
}
static long json_long(const char *json, const char *key) {
    const char *p = json_find(json, key);
    return p ? strtol(p, NULL, 10) : 0;
}

/* Pointer + length of a JSON string value (the value itself is NOT
   unescaped: every value we exchange is base64, so it never needs it). */
static int json_str_span(const char *json, const char *key,
                          const char **out, size_t *len) {
    const char *p = json_find(json, key);
    if (!p || *p != '"') return -1;
    p++;
    const char *end = strchr(p, '"');
    if (!end) return -1;
    *out = p;
    *len = (size_t)(end - p);
    return 0;
}

/* Little-endian readers for the inputs blob. */
static unsigned rd32(const unsigned char *p) {
    return (unsigned)p[0] | ((unsigned)p[1] << 8) |
           ((unsigned)p[2] << 16) | ((unsigned)p[3] << 24);
}
static unsigned long long rd64(const unsigned char *p) {
    unsigned long long v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

/* A file name is safe when it is a bare name: no separator, no "..". */
static int name_is_safe(const char *name, size_t n) {
    if (n == 0 || n > 255) return 0;
    if (name[0] == '.') return 0;
    for (size_t i = 0; i < n; i++) {
        char c = name[i];
        if (c == '/' || c == '\\' || c < 0x20) return 0;
    }
    return 1;
}

/* Direct 9p execution accepts clean absolute paths only in explicitly
   mounted/trusted trees. The host repeats this policy, but the guest is the
   security boundary and never relies on the host's validation alone. */
static int path_within(const char *path, const char *root) {
    size_t n = strlen(root);
    return !strcmp(path, root) ||
           (!strncmp(path, root, n) && path[n] == '/');
}

static int path_is_clean_absolute(const char *path) {
    size_t n = strlen(path);
    if (n < 2 || n >= 4096 || path[0] != '/' || path[n - 1] == '/' ||
        strstr(path, "//"))
        return 0;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)path[i] < 0x20 || path[i] == '\\') return 0;
    const char *part = path + 1;
    while (*part) {
        const char *slash = strchr(part, '/');
        size_t len = slash ? (size_t)(slash - part) : strlen(part);
        if (!len || (len == 1 && part[0] == '.') ||
            (len == 2 && part[0] == '.' && part[1] == '.'))
            return 0;
        if (!slash) break;
        part = slash + 1;
    }
    return 1;
}

static int direct_target_root(const char *path) {
    return path_within(path, SANDBOX_DIR) || path_within(path, "/bundle");
}

static int direct_exec_root(const char *path) {
    return direct_target_root(path) || path_within(path, "/usr") ||
           path_within(path, "/bin") || path_within(path, "/sbin");
}

static int direct_path_valid(const char *path, int target) {
    if (!path_is_clean_absolute(path)) return 0;
    if (target ? !direct_target_root(path) : !direct_exec_root(path)) return 0;
    char resolved[4096];
    if (!realpath(path, resolved) || !path_is_clean_absolute(resolved)) return 0;
    if (target ? !direct_target_root(resolved) : !direct_exec_root(resolved))
        return 0;
    struct stat st;
    if (target) {
        /* Bundle entrypoint symlinks are rejected even when they point back
           into the export; resource symlinks elsewhere remain untouched. */
        if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) return 0;
    } else if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
        return 0;
    }
    return 1;
}

/* ------------------------------------------------------------------ */
static int write_all(int fd, const void *buf, size_t n) {
    const char *p = buf;
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w <= 0) return -1;
        p += w; n -= (size_t)w;
    }
    return 0;
}
static int send_event(int fd, const char *json) {
    return write_all(fd, json, strlen(json)) || write_all(fd, "\n", 1);
}
static int send_data_event(int fd, const char *stream, const unsigned char *d, size_t n) {
    /* base64 encode on the fly */
    static const char *tb = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t cap = ((n + 2) / 3) * 4 + 64;
    char *msg = malloc(cap);
    if (!msg) return -1;
    size_t o = (size_t)snprintf(msg, cap, "{\"event\":\"%s\",\"data_b64\":\"", stream);
    for (size_t i = 0; i < n; i += 3) {
        unsigned v = (unsigned)d[i] << 16;
        if (i + 1 < n) v |= (unsigned)d[i+1] << 8;
        if (i + 2 < n) v |= (unsigned)d[i+2];
        msg[o++] = tb[(v >> 18) & 63];
        msg[o++] = tb[(v >> 12) & 63];
        msg[o++] = (i + 1 < n) ? tb[(v >> 6) & 63] : '=';
        msg[o++] = (i + 2 < n) ? tb[v & 63] : '=';
    }
    o += (size_t)snprintf(msg + o, cap - o, "\"}\n");
    int rc = write_all(fd, msg, o);
    free(msg);
    return rc;
}

/* Read one line (up to MAX_LINE). The request can be megabytes long (the
   program travels in base64), so it is read in blocks — one syscall per
   byte would take seconds. */
static char *read_line(int fd) {
    size_t cap = 65536, len = 0;
    char *buf = malloc(cap);
    if (!buf) return NULL;
    for (;;) {
        ssize_t r = read(fd, buf + len, cap - len - 1);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(buf);
            return NULL;
        }
        if (r == 0) {
            if (len == 0) { free(buf); return NULL; }
            break;                     /* EOF with a partial line */
        }
        len += (size_t)r;
        buf[len] = 0;
        char *nl = memchr(buf, '\n', len);
        if (nl) {
            len = (size_t)(nl - buf);
            buf[len] = 0;
            return buf;
        }
        if (len + 1 >= cap) {
            if (cap >= MAX_LINE) { free(buf); return NULL; }
            cap *= 2;
            if (cap > MAX_LINE) cap = MAX_LINE;
            char *nb = realloc(buf, cap);
            if (!nb) { free(buf); return NULL; }
            buf = nb;
        }
    }
    buf[len] = 0;
    return buf;
}

/* Growable text buffer for building one JSON line. */
typedef struct { char *data; size_t len, cap; } sbuf;
static int sbuf_init(sbuf *b, size_t cap) {
    b->data = malloc(cap);
    if (!b->data) return -1;
    b->len = 0;
    b->cap = cap;
    return 0;
}
static int sbuf_append(sbuf *b, const char *text, size_t n);
static int sbuf_puts(sbuf *b, const char *text) {
    return sbuf_append(b, text, strlen(text));
}
static int sbuf_append(sbuf *b, const char *text, size_t n) {
    if (b->len + n + 1 > b->cap) {
        size_t cap = b->cap ? b->cap : 4096;
        while (b->len + n + 1 > cap) cap *= 2;
        char *data = realloc(b->data, cap);
        if (!data) return -1;
        b->data = data;
        b->cap = cap;
    }
    memcpy(b->data + b->len, text, n);
    b->len += n;
    b->data[b->len] = 0;
    return 0;
}
static int sbuf_printf(sbuf *b, const char *fmt, ...) {
    char tmp[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    if (n < 0) return -1;
    if ((size_t)n >= sizeof tmp) n = (int)sizeof tmp - 1;
    return sbuf_append(b, tmp, (size_t)n);
}

/* Append a JSON string, including correct escapes for quotes, controls and
   invalid UTF-8 bytes (Linux file names are byte strings, not necessarily
   UTF-8). Valid UTF-8 is preserved so the host recovers the original name. */
static size_t valid_utf8_prefix(const unsigned char *s, size_t n) {
    if (!n) return 0;
    if (s[0] < 0x80) return 1;
    if (s[0] >= 0xc2 && s[0] <= 0xdf && n >= 2 &&
        (s[1] & 0xc0) == 0x80) return 2;
    if (s[0] >= 0xe0 && s[0] <= 0xef && n >= 3 &&
        (s[1] & 0xc0) == 0x80 && (s[2] & 0xc0) == 0x80 &&
        !(s[0] == 0xe0 && s[1] < 0xa0) &&
        !(s[0] == 0xed && s[1] >= 0xa0)) return 3;
    if (s[0] >= 0xf0 && s[0] <= 0xf4 && n >= 4 &&
        (s[1] & 0xc0) == 0x80 && (s[2] & 0xc0) == 0x80 &&
        (s[3] & 0xc0) == 0x80 &&
        !(s[0] == 0xf0 && s[1] < 0x90) &&
        !(s[0] == 0xf4 && s[1] >= 0x90)) return 4;
    return 0;
}

static int sbuf_json_string(sbuf *b, const char *text) {
    const unsigned char *s = (const unsigned char *)text;
    size_t n = strlen(text), i = 0;
    if (sbuf_puts(b, "\"") != 0) return -1;
    while (i < n) {
        unsigned char c = s[i];
        const char *escape = NULL;
        if (c == '"') escape = "\\\"";
        else if (c == '\\') escape = "\\\\";
        else if (c == '\b') escape = "\\b";
        else if (c == '\f') escape = "\\f";
        else if (c == '\n') escape = "\\n";
        else if (c == '\r') escape = "\\r";
        else if (c == '\t') escape = "\\t";
        if (escape) {
            if (sbuf_puts(b, escape) != 0) return -1;
            i++;
        } else if (c < 0x20) {
            if (sbuf_printf(b, "\\u%04x", (unsigned)c) != 0) return -1;
            i++;
        } else if (c < 0x80) {
            if (sbuf_append(b, text + i, 1) != 0) return -1;
            i++;
        } else {
            size_t valid = valid_utf8_prefix(s + i, n - i);
            if (valid) {
                if (sbuf_append(b, text + i, valid) != 0) return -1;
                i += valid;
            } else {
                /* U+00XX is a deterministic, valid JSON representation for
                   a non-UTF-8 name byte; it can never corrupt the framing. */
                if (sbuf_printf(b, "\\u%04x", (unsigned)c) != 0) return -1;
                i++;
            }
        }
    }
    return sbuf_puts(b, "\"");
}

static int fs_diff_walk(const char *root, const char *relative, sbuf *b,
                        int *first, unsigned *count, unsigned depth) {
    if (depth > 64 || *count > 10000) return -1;
    char *dir_path = NULL;
    if (!*relative) {
        dir_path = strdup(root);
    } else {
        size_t n = strlen(root) + strlen(relative) + 2;
        dir_path = malloc(n);
        if (dir_path) snprintf(dir_path, n, "%s/%s", root, relative);
    }
    if (!dir_path) return -1;
    DIR *d = opendir(dir_path);
    free(dir_path);
    if (!d) return -1;
    int rc = -1;
    struct dirent *e;
    errno = 0;
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        size_t rel_cap = strlen(relative) + strlen(e->d_name) + 2;
        char *rel = malloc(rel_cap);
        if (!rel) goto done;
        if (*relative) snprintf(rel, rel_cap, "%s/%s", relative, e->d_name);
        else snprintf(rel, rel_cap, "%s", e->d_name);
        size_t path_cap = strlen(root) + strlen(rel) + 2;
        char *path = malloc(path_cap);
        if (!path) { free(rel); goto done; }
        snprintf(path, path_cap, "%s/%s", root, rel);
        struct stat st;
        if (lstat(path, &st) != 0) { free(path); free(rel); goto done; }
        if (S_ISDIR(st.st_mode)) {
            free(path);
            if (fs_diff_walk(root, rel, b, first, count, depth + 1) != 0) {
                free(rel);
                goto done;
            }
            free(rel);
            errno = 0;
            continue;
        }
        if (S_ISREG(st.st_mode)) {
            if (++*count > 10000) { free(path); free(rel); goto done; }
            int file = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            free(path);
            if (file < 0) { free(rel); goto done; }
            sha256_ctx c;
            sha256_init(&c);
            unsigned char buf[65536];
            unsigned long long total = 0;
            for (;;) {
                ssize_t got = read(file, buf, sizeof buf);
                if (got > 0) {
                    sha256_update(&c, buf, (size_t)got);
                    total += (unsigned long long)got;
                } else if (got == 0) {
                    break;
                } else if (errno != EINTR) {
                    close(file);
                    free(rel);
                    goto done;
                }
            }
            if (close(file) != 0) { free(rel); goto done; }
            char hex[65];
            sha256_hex(&c, hex);
            if (sbuf_puts(b, *first ? "" : ",") != 0 ||
                sbuf_puts(b, "{\"path\":") != 0 ||
                sbuf_json_string(b, rel) != 0 ||
                sbuf_printf(b, ",\"size\":%llu,\"sha256\":\"%s\"}",
                            total, hex) != 0) {
                free(rel);
                goto done;
            }
            *first = 0;
        } else {
            free(path);
        }
        free(rel);
        errno = 0;
    }
    if (errno != 0) goto done;
    rc = 0;
done:
    if (closedir(d) != 0) rc = -1;
    return rc;
}

static int fs_diff_root(int fd, const char *root) {
    /* Everything below /work is new: recurse, include dotfiles, and emit one
       strictly valid JSON line. Errors fail closed instead of silently
       omitting files. */
    sbuf b;
    if (sbuf_init(&b, 8192) != 0) return -1;
    int first = 1;
    unsigned count = 0;
    int rc = sbuf_puts(&b, "{\"event\":\"fs_diff\",\"created\":[");
    if (rc == 0) rc = fs_diff_walk(root, "", &b, &first, &count, 0);
    if (rc == 0) rc = sbuf_puts(&b, "]}\n");
    if (rc == 0) rc = write_all(fd, b.data, b.len);
    free(b.data);
    return rc;
}

static int fs_diff(int fd) {
    return fs_diff_root(fd, WORK_DIR);
}

/* The program must never turn /sandbox writable again. A remount error or a
   missing ST_RDONLY verification aborts the exec (fail closed). */
static int seal_sandbox(void) {
    if (mount(SANDBOX_DIR, SANDBOX_DIR, NULL,
              MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL) != 0)
        return -1;
    struct statvfs st;
    return statvfs(SANDBOX_DIR, &st) == 0 && (st.f_flag & ST_RDONLY) ? 0 : -1;
}

static int mount_is_read_only(const char *path) {
    struct statvfs st;
    return statvfs(path, &st) == 0 && (st.f_flag & ST_RDONLY) ? 0 : -1;
}

/* Remove everything inside a directory (the mount point stays). */
static int wipe_dir(const char *path) {
    DIR *d = opendir(path);
    if (!d) return -1;
    int rc = 0;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        char p[4096];
        if (snprintf(p, sizeof p, "%s/%s", path, e->d_name) >= (int)sizeof p) {
            rc = -1;
            continue;
        }
        struct stat st;
        if (lstat(p, &st) != 0) { rc = -1; continue; }
        if (S_ISDIR(st.st_mode)) {
            if (wipe_dir(p) != 0 || rmdir(p) != 0) rc = -1;
        } else if (unlink(p) != 0) {
            rc = -1;
        }
    }
    if (closedir(d) != 0) rc = -1;
    return rc;
}

static int write_file(const char *path, const unsigned char *data, size_t n,
                      int mode) {
    FILE *fh = fopen(path, "wb");
    if (!fh) return -1;
    if (n && fwrite(data, 1, n, fh) != n) { fclose(fh); return -1; }
    fclose(fh);
    chmod(path, mode);
    return 0;
}

/* Copy a file (used for the program living on the read-only input disk). */
static int copy_file(const char *src, const char *dst) {
    FILE *in = fopen(src, "rb");
    if (!in) return -1;
    FILE *out = fopen(dst, "wb");
    if (!out) { fclose(in); return -1; }
    unsigned char buf[65536];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, in)) > 0) {
        if (fwrite(buf, 1, n, out) != n) { fclose(in); fclose(out); return -1; }
    }
    fclose(in);
    fclose(out);
    chmod(dst, 0755);
    return 0;
}


/* ------------------------------------------------------------------------- */
/* Hardening of the guest (§8.1: the microVM runs hostile code).              */
/* ------------------------------------------------------------------------- */

/* Device nodes that must never be reachable from the program: they either
   expose the physical memory of the guest or the devices of the host. */
static void hide_dangerous_devices(void) {
    static const char *nodes[] = {
        "/dev/mem", "/dev/kmem", "/dev/port", "/dev/kvm",
        "/dev/mapper/control", "/dev/dri/card0", "/dev/dri/renderD128",
        "/dev/snd/controlC0", "/dev/full", "/dev/random",
    };
    for (size_t i = 0; i < sizeof nodes / sizeof nodes[0]; i++)
        unlink(nodes[i]);
}

/* Close every inherited descriptor except stdin/stdout/stderr. close_range
   is atomic from the payload's perspective; /proc and a bounded-by-the-
   kernel NOFILE loop are fallbacks for older guest kernels. */
static int close_payload_fds(void) {
#ifdef SYS_close_range
    if (syscall(SYS_close_range, 3u, ~0u, 0u) == 0) return 0;
    if (errno != ENOSYS && errno != EINVAL && errno != EPERM) return -1;
#endif
    DIR *d = opendir("/proc/self/fd");
    if (d) {
        int directory_fd = dirfd(d);
        struct dirent *e;
        while ((e = readdir(d))) {
            char *end = NULL;
            long fd = strtol(e->d_name, &end, 10);
            if (end && !*end && fd >= 3 && fd != directory_fd)
                close((int)fd);
        }
        return closedir(d);
    }
    long maximum = sysconf(_SC_OPEN_MAX);
    if (maximum < 0) maximum = 65536;
    for (long fd = 3; fd < maximum; fd++) close((int)fd);
    return 0;
}

static int make_cloexec_pipe(int fds[2]) {
    if (pipe2(fds, O_CLOEXEC) == 0) return 0;
    if (errno != ENOSYS) return -1;
    if (pipe(fds) != 0) return -1;
    if (fcntl(fds[0], F_SETFD, FD_CLOEXEC) != 0 ||
        fcntl(fds[1], F_SETFD, FD_CLOEXEC) != 0) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    return 0;
}

static long long monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int set_rlimit_checked(int resource, rlim_t value) {
    struct rlimit rl = {value, value}, verify;
    if (setrlimit(resource, &rl) != 0) return -1;
    return getrlimit(resource, &verify) == 0 &&
           verify.rlim_cur == value && verify.rlim_max == value ? 0 : -1;
}

/* Remove the ENTIRE bounding/effective/permitted/inheritable capability
   surface (including CAP_SYS_RESOURCE), then exec as nobody. Every step is
   checked: inability to harden is a failed exec, never a degraded payload. */
static int drop_privileges(void) {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
    for (int cap = 0; cap <= CAP_LAST_CAP; cap++) {
        int present = prctl(PR_CAPBSET_READ, cap, 0, 0, 0);
        if (present < 0) {
            if (errno == EINVAL) break; /* first capability unknown to kernel */
            return -1;
        }
        if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) != 0) return -1;
    }
    if (setgroups(0, NULL) != 0 || setresgid(SANDBOX_GID, SANDBOX_GID, SANDBOX_GID) != 0 ||
        setresuid(SANDBOX_UID, SANDBOX_UID, SANDBOX_UID) != 0)
        return -1;
    if (getuid() != SANDBOX_UID || geteuid() != SANDBOX_UID ||
        getgid() != SANDBOX_GID || getegid() != SANDBOX_GID)
        return -1;

    struct __user_cap_header_struct hdr;
    struct __user_cap_data_struct data[2];
    memset(&hdr, 0, sizeof hdr);
    memset(data, 0, sizeof data);
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    hdr.pid = 0;
    if (syscall(SYS_capset, &hdr, data) != 0) return -1;
    if (syscall(SYS_capget, &hdr, data) != 0) return -1;
    for (size_t i = 0; i < 2; i++)
        if (data[i].effective || data[i].permitted || data[i].inheritable)
            return -1;
    for (int cap = 0; cap <= CAP_LAST_CAP; cap++) {
        int present = prctl(PR_CAPBSET_READ, cap, 0, 0, 0);
        if (present < 0 && errno == EINVAL) break;
        if (present != 0) return -1;
    }
    return 0;
}

/* One entry of the inputs blob. */
typedef struct {
    char name[256];
    unsigned long long size;
    const unsigned char *data;
} input_entry;

/* Parse the inputs blob. Pure: no filesystem access. */
static int parse_inputs(const unsigned char *blob, size_t n,
                        input_entry **out, unsigned *count) {
    *out = NULL;
    *count = 0;
    if (n < 9) return -1;
    if (memcmp(blob, "SLIN", 4) != 0) return -1;
    if (blob[4] != 1) return -1;
    unsigned total = rd32(blob + 5);
    if (total > 4096) return -1;
    input_entry *entries = NULL;
    if (total) {
        entries = calloc(total, sizeof *entries);
        if (!entries) return -1;
    }
    size_t off = 9;
    unsigned i;
    for (i = 0; i < total; i++) {
        if (off + 12 > n) { free(entries); return -1; }
        unsigned name_len = rd32(blob + off);
        unsigned long long size = rd64(blob + off + 4);
        off += 12;
        if (name_len == 0 || name_len > 255) { free(entries); return -1; }
        if (off + name_len + size > n) { free(entries); return -1; }
        if (!name_is_safe((const char *)blob + off, name_len)) {
            free(entries);
            return -1;
        }
        memcpy(entries[i].name, blob + off, name_len);
        entries[i].name[name_len] = 0;
        entries[i].size = size;
        entries[i].data = blob + off + name_len;
        off += name_len + (size_t)size;
    }
    if (off != n) { free(entries); return -1; }
    *out = entries;
    *count = total;
    return 0;
}

/* Decode the inputs blob and materialise every file in /sandbox. */
static int write_inputs(const char *b64, size_t b64len) {
    unsigned char *blob = malloc(b64len ? b64len : 1);
    if (!blob) return -1;
    long n = b64_decode(b64, b64len, blob);
    input_entry *entries = NULL;
    unsigned count = 0;
    if (parse_inputs(blob, (size_t)n, &entries, &count) != 0) {
        free(blob);
        return -1;
    }
    int rc = 0;
    for (unsigned i = 0; i < count; i++) {
        char path[512];
        snprintf(path, sizeof path, "%s/%s", SANDBOX_DIR, entries[i].name);
        if (write_file(path, entries[i].data, (size_t)entries[i].size, 0644) != 0) {
            rc = -1;
            break;
        }
    }
    free(entries);
    free(blob);
    return rc;
}

static void child_fail(const char *what) {
    dprintf(STDERR_FILENO, "agent: %s: %s\n", what, strerror(errno));
    _exit(126);
}

static int forward_available(int pipe_fd, int conn, const char *stream,
                             int *is_open) {
    unsigned char buf[8192];
    for (;;) {
        ssize_t got = read(pipe_fd, buf, sizeof buf);
        if (got > 0) {
            if (send_data_event(conn, stream, buf, (size_t)got) != 0) return -1;
            continue;
        }
        if (got == 0) {
            close(pipe_fd);
            *is_open = 0;
            return 0;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return -1;
    }
}

static int handle_exec(int fd, const char *line) {
    long timeout_s = json_long(line, "timeout_s");
    long memory_mb = json_long(line, "memory_mb");
    long max_proc  = json_long(line, "max_processes");
    long cpu_percent = json_long(line, "cpu_percent");

    const char *av = json_find(line, "argv_b64");
    char *argv_blob = NULL;
    long argv_len = 0;
    if (av && *av == '"') {
        av++;
        const char *end = strchr(av, '"');
        if (!end) return -1;
        argv_len = (long)(end - av);
        argv_blob = malloc((size_t)argv_len + 1);
        if (!argv_blob) return -1;
        argv_len = b64_decode(av, (size_t)argv_len, (unsigned char *)argv_blob);
        argv_blob[argv_len] = 0;
    }
    char *argv[MAX_ARGS] = {0};
    int argc = 0;
    if (argv_blob && argv_len > 0) {
        argv[argc++] = argv_blob;
        for (long i = 0; i < argv_len - 1 && argc < MAX_ARGS - 1; i++)
            if (argv_blob[i] == 0) argv[argc++] = argv_blob + i + 1;
    }
    argv[argc] = NULL;
    if (argc == 0) { free(argv_blob); return -1; }

    const char *dp = NULL;
    size_t dpn = 0;
    int direct_key = json_str_span(line, "program_path_b64", &dp, &dpn) == 0;
    int direct = direct_key && dpn > 0;
    char direct_path[4096];
    const char *prog_name = NULL;
    char prog_path[512];
    if (direct_key) {
        /* A present but empty direct path is an error, never a downgrade to
           the legacy input-disk branch. 5460 is base64 for a 4095-byte path. */
        if (!direct || dpn > 5460) {
            send_event(fd, "{\"event\":\"error\",\"message\":\"invalid direct program path\"}");
            free(argv_blob);
            return -1;
        }
        long path_len = b64_decode(dp, dpn, (unsigned char *)direct_path);
        if (path_len <= 0 || path_len >= (long)sizeof direct_path) {
            free(argv_blob);
            return -1;
        }
        direct_path[path_len] = 0;
        if (strlen(direct_path) != (size_t)path_len ||
            !direct_path_valid(direct_path, 1) ||
            !direct_path_valid(argv[0], 0)) {
            send_event(fd, "{\"event\":\"error\",\"message\":\"unsafe path outside explicit mounts\"}");
            free(argv_blob);
            return -1;
        }
    } else {
        const char *slash = strrchr(argv[0], '/');
        prog_name = slash ? slash + 1 : argv[0];
        if (!name_is_safe(prog_name, strlen(prog_name))) {
            send_event(fd, "{\"event\":\"error\",\"message\":\"unsafe program name\"}");
            free(argv_blob);
            return -1;
        }
        if (snprintf(prog_path, sizeof prog_path, "%s/%s", SANDBOX_DIR, prog_name) >=
            (int)sizeof prog_path) {
            free(argv_blob);
            return -1;
        }
        argv[0] = prog_path;
    }

    if ((mkdir(SANDBOX_DIR, 0755) != 0 && errno != EEXIST) ||
        (mkdir(WORK_DIR, 0755) != 0 && errno != EEXIST)) {
        send_event(fd, "{\"event\":\"error\",\"message\":\"cannot create guest directories\"}");
        free(argv_blob);
        return -1;
    }

    const char *pb = NULL;
    size_t pbn = 0;
    int have_b64 = json_str_span(line, "program_b64", &pb, &pbn) == 0 && pbn > 0;
    if (direct && have_b64) {
        send_event(fd, "{\"event\":\"error\",\"message\":\"9p direct path cannot carry program bytes\"}");
        free(argv_blob);
        return -1;
    }
    if (direct) {
        /* The program and inputs already exist only on their RO 9p exports. */
    } else if (have_b64) {
        unsigned char *prog = malloc(pbn);
        if (!prog) { free(argv_blob); return -1; }
        long pn = b64_decode(pb, pbn, prog);
        int w = write_file(prog_path, prog, (size_t)pn, 0755);
        free(prog);
        if (w != 0) {
            send_event(fd, "{\"event\":\"error\",\"message\":\"cannot write program\"}");
            free(argv_blob);
            return -1;
        }
    } else {
        char on_disk[512];
        if (snprintf(on_disk, sizeof on_disk, "/inputs/%s", prog_name) >=
            (int)sizeof on_disk || access(on_disk, R_OK) != 0) {
            send_event(fd, "{\"event\":\"error\",\"message\":\"program not found\"}");
            free(argv_blob);
            return -1;
        }
        if (copy_file(on_disk, prog_path) != 0) {
            send_event(fd, "{\"event\":\"error\",\"message\":\"cannot copy program\"}");
            free(argv_blob);
            return -1;
        }
    }

    const char *ib = NULL;
    size_t ibn = 0;
    int have_inputs = json_str_span(line, "inputs_b64", &ib, &ibn) == 0 && ibn > 0;
    if (direct && have_inputs) {
        send_event(fd, "{\"event\":\"error\",\"message\":\"9p direct path cannot carry input bytes\"}");
        free(argv_blob);
        return -1;
    }
    if (!direct && have_inputs && write_inputs(ib, ibn) != 0) {
        send_event(fd, "{\"event\":\"error\",\"message\":\"invalid inputs blob\"}");
        free(argv_blob);
        return -1;
    }

    if (wipe_dir(WORK_DIR) != 0 || chmod(WORK_DIR, 0755) != 0 ||
        chown(WORK_DIR, SANDBOX_UID, SANDBOX_GID) != 0) {
        send_event(fd, "{\"event\":\"error\",\"message\":\"cannot prepare writable workdir\"}");
        free(argv_blob);
        return -1;
    }
    if (seal_sandbox() != 0 ||
        (direct && path_within(direct_path, "/bundle") &&
         mount_is_read_only("/bundle") != 0) ||
        (direct && path_within(argv[0], "/usr") &&
         mount_is_read_only("/usr") != 0)) {
        send_event(fd, "{\"event\":\"error\",\"message\":\"cannot verify explicit mounts read-only\"}");
        free(argv_blob);
        return -1;
    }

    int outp[2] = {-1, -1}, errp[2] = {-1, -1};
    if (make_cloexec_pipe(outp) != 0 || make_cloexec_pipe(errp) != 0) {
        if (outp[0] >= 0) { close(outp[0]); close(outp[1]); }
        free(argv_blob);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(outp[0]); close(outp[1]); close(errp[0]); close(errp[1]);
        free(argv_blob);
        return -1;
    }
    if (pid == 0) {
        if (setpgid(0, 0) != 0) child_fail("setpgid");
        if (dup2(outp[1], STDOUT_FILENO) < 0 || dup2(errp[1], STDERR_FILENO) < 0)
            child_fail("dup2");
        if (memory_mb > 0) {
            const rlim_t mib = (rlim_t)1024 * 1024;
            if ((rlim_t)memory_mb > RLIM_INFINITY / mib ||
                set_rlimit_checked(RLIMIT_AS, (rlim_t)memory_mb * mib) != 0)
                child_fail("RLIMIT_AS");
        }
        if (max_proc > 0 && set_rlimit_checked(RLIMIT_NPROC, (rlim_t)max_proc) != 0)
            child_fail("RLIMIT_NPROC");
        if (timeout_s > 0) {
            __int128 budget = (__int128)timeout_s *
                              (cpu_percent > 0 ? cpu_percent : 100);
            unsigned long long cpu_s = (unsigned long long)((budget + 99) / 100);
            unsigned long long ceiling = (unsigned long long)timeout_s + 5;
            if (cpu_s < 1) cpu_s = 1;
            if (cpu_s > ceiling) cpu_s = ceiling;
            if (set_rlimit_checked(RLIMIT_CPU, (rlim_t)cpu_s) != 0)
                child_fail("RLIMIT_CPU");
        }
        if (set_rlimit_checked(RLIMIT_NOFILE, 1024) != 0)
            child_fail("RLIMIT_NOFILE");
        if (chdir(WORK_DIR) != 0) child_fail("chdir /work");
        if (drop_privileges() != 0) child_fail("drop all privileges");
        /* This closes the listening socket, the connected vsock and both
           original pipe ends. Only 0/1/2 survive into the payload. */
        if (close_payload_fds() != 0) child_fail("close inherited descriptors");
        execv(argv[0], argv);
        child_fail("execv");
    }

    close(outp[1]);
    close(errp[1]);
    free(argv_blob);
    if (fcntl(outp[0], F_SETFL, fcntl(outp[0], F_GETFL, 0) | O_NONBLOCK) != 0 ||
        fcntl(errp[0], F_SETFL, fcntl(errp[0], F_GETFL, 0) | O_NONBLOCK) != 0) {
        kill(-pid, SIGKILL);
        kill(pid, SIGKILL);
        int ignored;
        while (waitpid(pid, &ignored, 0) < 0 && errno == EINTR) {}
        close(outp[0]); close(errp[0]);
        return -1;
    }

    int status = 0, child_done = 0, out_open = 1, err_open = 1;
    int timed_out = 0, failed = 0;
    long long started = monotonic_ms();
    if (started < 0) failed = 1;
    while (!failed && (!child_done || out_open || err_open)) {
        if (!child_done) {
            pid_t got = waitpid(pid, &status, WNOHANG);
            if (got == pid) {
                child_done = 1;
                /* No orphaned payload process may survive the leader and keep
                   writing /work while the diff is calculated. */
                kill(-pid, SIGKILL);
            } else if (got < 0 && errno != EINTR) {
                failed = 1;
                break;
            }
        }
        long long now = monotonic_ms();
        if (now < 0) { failed = 1; break; }
        if (timeout_s > 0 && now - started >= (long long)timeout_s * 1000) {
            timed_out = 1;
            kill(-pid, SIGKILL);
            kill(pid, SIGKILL);
            if (!child_done) {
                while (waitpid(pid, &status, 0) < 0) {
                    if (errno != EINTR) { failed = 1; break; }
                }
                child_done = 1;
            }
        }

        struct pollfd fds[2];
        nfds_t count = 0;
        if (out_open) fds[count++] = (struct pollfd){outp[0], POLLIN | POLLHUP | POLLERR, 0};
        if (err_open) fds[count++] = (struct pollfd){errp[0], POLLIN | POLLHUP | POLLERR, 0};
        int pr = poll(fds, count, 50);
        if (pr < 0) {
            if (errno == EINTR) continue;
            failed = 1;
            break;
        }
        for (nfds_t i = 0; i < count; i++) {
            if (!fds[i].revents) continue;
            int is_out = out_open && fds[i].fd == outp[0];
            if (forward_available(fds[i].fd, fd, is_out ? "stdout" : "stderr",
                                  is_out ? &out_open : &err_open) != 0) {
                failed = 1;
                break;
            }
        }
    }

    if (failed) {
        kill(-pid, SIGKILL);
        kill(pid, SIGKILL);
        if (!child_done) {
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        }
    }
    if (out_open) close(outp[0]);
    if (err_open) close(errp[0]);
    if (failed) return -1;

    long code;
    int sig = 0;
    if (WIFEXITED(status)) code = WEXITSTATUS(status);
    else if (WIFSIGNALED(status)) {
        sig = WTERMSIG(status);
        code = 128 + sig;
    } else {
        send_event(fd, "{\"event\":\"error\",\"message\":\"invalid child wait status\"}");
        return -1;
    }
    char result[192];
    snprintf(result, sizeof result,
             "{\"event\":\"result\",\"exit_code\":%ld,\"signal\":%s%d,\"timed_out\":%s}",
             code, sig ? "" : "null", sig, timed_out ? "true" : "false");
    /* Avoid a malformed null0 when no signal was reported. */
    if (!sig)
        snprintf(result, sizeof result,
                 "{\"event\":\"result\",\"exit_code\":%ld,\"signal\":null,\"timed_out\":%s}",
                 code, timed_out ? "true" : "false");
    if (send_event(fd, result) != 0) return -1;
    if (fs_diff(fd) != 0) {
        send_event(fd, "{\"event\":\"error\",\"message\":\"filesystem diff failed\"}");
        return -1;
    }
    return 0;
}
#ifndef AGENT_TEST
/* Decode mode: parse an inputs blob and print "name<TAB>size" per entry.
   Used by the cross-implementation test (Python builds the blob, the agent
   parses it) and to inspect what the host sent. */
static int decode_mode(const char *path) {
    FILE *fh = fopen(path, "rb");
    if (!fh) { perror("open blob"); return 1; }
    fseek(fh, 0, SEEK_END);
    long size = ftell(fh);
    fseek(fh, 0, SEEK_SET);
    if (size < 0) { fclose(fh); return 1; }
    unsigned char *blob = malloc((size_t)size ? (size_t)size : 1);
    if (!blob) { fclose(fh); return 1; }
    size_t got = fread(blob, 1, (size_t)size, fh);
    fclose(fh);
    input_entry *entries = NULL;
    unsigned count = 0;
    if (parse_inputs(blob, got, &entries, &count) != 0) {
        fprintf(stderr, "blob inválido\n");
        free(blob);
        return 1;
    }
    printf("count=%u\n", count);
    for (unsigned i = 0; i < count; i++)
        printf("%s\t%llu\n", entries[i].name, entries[i].size);
    free(entries);
    free(blob);
    return 0;
}
#endif /* !AGENT_TEST */

int agent_main(void) {
    signal(SIGPIPE, SIG_IGN);
    hide_dangerous_devices();
    int ls = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (ls < 0) { perror("vsock socket"); return 1; }
    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof addr);
    addr.svm_family = AF_VSOCK;
    addr.svm_port = VSOCK_PORT;
    addr.svm_cid = VMADDR_CID_ANY;
    if (bind(ls, (struct sockaddr *)&addr, sizeof addr) < 0 || listen(ls, 1) < 0) {
        perror("vsock bind/listen");
        close(ls);
        return 1;
    }
    for (;;) {
        int conn = accept4(ls, NULL, NULL, SOCK_CLOEXEC);
        if (conn < 0 && (errno == ENOSYS || errno == EINVAL)) {
            conn = accept(ls, NULL, NULL);
            if (conn >= 0 && fcntl(conn, F_SETFD, FD_CLOEXEC) != 0) {
                close(conn);
                conn = -1;
            }
        }
        if (conn < 0) {
            if (errno == EINTR) continue;
            close(ls);
            return 1;
        }
        char *line = read_line(conn);
        if (line) {
            if (json_find(line, "exec") || strstr(line, "\"cmd\":\"exec\""))
                handle_exec(conn, line);
            free(line);
        }
        close(conn);
    }
}

#ifdef AGENT_TEST
/* Self-tests for the pure helpers (no vsock needed). */
static int fail = 0;
#define CHECK(cond) do { if (!(cond)) { printf("FAIL %s:%d\n", __FILE__, __LINE__); fail = 1; } } while (0)

int main(void) {
    unsigned char out[64];
    /* base64: "ola" -> "b2xh" */
    CHECK(b64_decode("b2xh", 4, out) == 3 && memcmp(out, "ola", 3) == 0);
    /* FIPS boundary vectors: 56..63 and 120 bytes require two tail blocks.
       The same deterministic bytes are also used by the real VM selftest. */
    static const size_t sizes[] = {0, 3, 55, 56, 63, 64, 119, 120};
    static const char *digests[] = {
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "b39fad1a1075f64570b3226d339ea818f9c66ecd2f1c59fd8b9c5a32b54c513f",
        "2900465fcb533e05a158fd2b3be0e5e3b03740d83060aa3580e0d98a96bf2384",
        "31454ff48ef36af2f08fd511bdc37d9d5855ac23e992e5ff5445cb6b7674a674",
        "5f6401b96532c36de4e65beec0409b69b1d181864c8009b7a04f43e5d56350d1",
        "94eb5de4943613fd048dc93393ab06877405faa39c11f53e9386083339833e7e",
        "b0dc41b1a384e2f1203f0351b38fbeaafceef577ce1191d5bfc25da39f721eae",
        "5df24dd802ac26132ce608dcb5f09841eef039ee0f152acf98d26d17fe4e88e6",
    };
    unsigned char data[120];
    for (size_t i = 0; i < sizeof data; i++) data[i] = (unsigned char)(i * 37 + 11);
    sha256_ctx c; char hex[65];
    for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        sha256_init(&c);
        size_t split = sizes[i] / 2;
        sha256_update(&c, data, split);
        sha256_update(&c, data + split, sizes[i] - split);
        sha256_hex(&c, hex);
        CHECK(strcmp(hex, digests[i]) == 0);
    }
    /* json helpers */
    const char *j = "{\"cmd\":\"exec\",\"argv_b64\":\"AAEC\",\"limits\":{\"memory_mb\":256}}";
    char v[32];
    CHECK(json_str(j, "cmd", v, sizeof v) == 0 && strcmp(v, "exec") == 0);
    CHECK(json_long(j, "memory_mb") == 256);
    CHECK(json_long(j, "missing") == 0);
    /* json_str_span: pointer + length of a long base64 value */
    const char *p2 = NULL; size_t l2 = 0;
    CHECK(json_str_span(j, "argv_b64", &p2, &l2) == 0 && l2 == 4 &&
          memcmp(p2, "AAEC", 4) == 0);
    /* name safety */
    CHECK(name_is_safe("prog", 4) == 1);
    CHECK(name_is_safe("../evil", 7) == 0);
    CHECK(name_is_safe("a/b", 3) == 0);
    CHECK(name_is_safe(".hidden", 7) == 0);
    CHECK(name_is_safe("", 0) == 0);
    /* Direct-mount paths: absolute is not sufficient; dot components,
       repeated separators and non-explicit roots are all rejected. */
    CHECK(path_is_clean_absolute("/sandbox/prog") == 1);
    CHECK(path_is_clean_absolute("/bundle/bin/main.py") == 1);
    CHECK(path_is_clean_absolute("/sandbox/../etc/passwd") == 0);
    CHECK(path_is_clean_absolute("/sandbox//prog") == 0);
    CHECK(path_is_clean_absolute("sandbox/prog") == 0);
    CHECK(path_is_clean_absolute("/sandbox/./prog") == 0);
    CHECK(direct_target_root("/bundle/bin/main.py") == 1);
    CHECK(direct_target_root("/etc/passwd") == 0);
    CHECK(direct_exec_root("/usr/bin/python3") == 1);
    CHECK(direct_exec_root("/home/user/prog") == 0);
    /* inputs blob: hand-built (magic, version, count=1, name_len, size,
       name, data) */
    unsigned char blob[64];
    size_t o = 0;
    memcpy(blob + o, "SLIN", 4); o += 4;
    blob[o++] = 1;
    blob[o++] = 1; blob[o++] = 0; blob[o++] = 0; blob[o++] = 0;  /* count=1 */
    blob[o++] = 5; blob[o++] = 0; blob[o++] = 0; blob[o++] = 0;  /* name_len=5 */
    blob[o++] = 3; blob[o++] = 0; blob[o++] = 0; blob[o++] = 0;  /* size=3 */
    blob[o++] = 0; blob[o++] = 0; blob[o++] = 0; blob[o++] = 0;
    memcpy(blob + o, "a.txt", 5); o += 5;
    blob[o++] = 'x'; blob[o++] = 'y'; blob[o++] = 'z';
    input_entry *entries = NULL; unsigned count = 0;
    CHECK(parse_inputs(blob, o, &entries, &count) == 0);
    CHECK(count == 1);
    if (count == 1) {
        CHECK(strcmp(entries[0].name, "a.txt") == 0);
        CHECK(entries[0].size == 3);
        CHECK(memcmp(entries[0].data, "xyz", 3) == 0);
        free(entries);
    }
    /* truncated blob must be rejected */
    CHECK(parse_inputs(blob, o - 1, &entries, &count) != 0);
    /* bad magic */
    blob[0] = 'X';
    CHECK(parse_inputs(blob, o, &entries, &count) != 0);
    /* read_line must handle a long line in blocks (the request can be
       megabytes long: the program travels in base64). */
    {
        int fds[2];
        if (pipe(fds) == 0) {
            pid_t pid = fork();
            if (pid == 0) {
                close(fds[0]);
                size_t n = 400000;
                char *big = malloc(n + 2);
                if (big) {
                    memset(big, 'x', n);
                    big[n] = '\n';
                    big[n + 1] = 0;
                    ssize_t w = write(fds[1], big, n + 1);
                    (void)w;
                    free(big);
                }
                close(fds[1]);
                _exit(0);
            }
            close(fds[1]);
            char *line = read_line(fds[0]);
            CHECK(line != NULL);
            if (line) {
                CHECK(strlen(line) == 400000);
                free(line);
            }
            close(fds[0]);
            int st;
            waitpid(pid, &st, 0);
        }
    }
    /* Recursive fs diff: dotfiles, nested paths and JSON escaping. */
    {
        char root[] = "/tmp/sandboxlab-agent-test-XXXXXX";
        if (mkdtemp(root)) {
            char hidden[512], nested[512], quoted[512];
            snprintf(hidden, sizeof hidden, "%s/.hidden", root);
            snprintf(nested, sizeof nested, "%s/nested", root);
            snprintf(quoted, sizeof quoted, "%s/nested/quo\"te\n.txt", root);
            CHECK(write_file(hidden, (const unsigned char *)"abc", 3, 0644) == 0);
            CHECK(mkdir(nested, 0755) == 0);
            CHECK(write_file(quoted, (const unsigned char *)"x", 1, 0644) == 0);
            static const size_t sizes[] = {0, 3, 55, 56, 63, 64, 119, 120};
            unsigned char vector[120];
            for (size_t i = 0; i < sizeof vector; i++)
                vector[i] = (unsigned char)(i * 37 + 11);
            for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
                char path[512];
                snprintf(path, sizeof path, "%s/nested/sha256_%zu.bin",
                         root, sizes[i]);
                CHECK(write_file(path, vector, sizes[i], 0644) == 0);
            }
            int fds[2];
            CHECK(make_cloexec_pipe(fds) == 0);
            CHECK(fcntl(fds[0], F_GETFD) & FD_CLOEXEC);
            CHECK(fs_diff_root(fds[1], root) == 0);
            close(fds[1]);
            char json[16384];
            ssize_t got = read(fds[0], json, sizeof json - 1);
            CHECK(got > 0);
            if (got > 0) {
                json[got] = 0;
                CHECK(strstr(json, "\".hidden\"") != NULL);
                CHECK(strstr(json, "nested/quo\\\"te\\n.txt") != NULL);
                for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
                    char needle[128];
                    snprintf(needle, sizeof needle,
                             "\"nested/sha256_%zu.bin\"", sizes[i]);
                    CHECK(strstr(json, needle) != NULL);
                }
                CHECK(strstr(json, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") != NULL);
            }
            close(fds[0]);
            CHECK(wipe_dir(root) == 0);
            CHECK(rmdir(root) == 0);
        } else {
            CHECK(0);
        }
    }
    /* The pre-exec close routine leaves no inherited descriptor behind. */
    {
        int fds[2];
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) == 0) {
            pid_t pid = fork();
            if (pid == 0) {
                int ok = close_payload_fds() == 0 &&
                         fcntl(fds[0], F_GETFD) < 0 && errno == EBADF &&
                         fcntl(fds[1], F_GETFD) < 0 && errno == EBADF;
                _exit(ok ? 0 : 1);
            }
            close(fds[0]); close(fds[1]);
            int st = 0;
            CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
        } else {
            CHECK(0);
        }
    }
    if (!fail) printf("ALL OK\n");
    return fail;
}
#else
int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "--decode") == 0)
        return decode_mode(argv[2]);
    return agent_main();
}
#endif
