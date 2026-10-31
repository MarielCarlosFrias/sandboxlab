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
 *    "program_b64":"<optional: program bytes>","inputs_b64":...}
 * Program source: program_b64 written to /sandbox/<name>, or (when absent)
 * the read-only input disk already mounted at /inputs.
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
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/resource.h>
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
#define WORK_DIR "/work"
#define SANDBOX_DIR "/sandbox"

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
        w[i] = (p[i*4]<<24)|(p[i*4+1]<<16)|(p[i*4+2]<<8)|p[i*4+3];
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
    unsigned char tail[72];
    size_t n = c->n;
    memcpy(tail, c->buf, n);
    tail[n++] = 0x80;
    while (n % 64 != 56) tail[n++] = 0;
    uint64_t bits = c->len * 8;
    for (int i = 7; i >= 0; i--) tail[n++] = (unsigned char)(bits >> (i*8));
    sha256_block(c, tail);            /* handles one extra block max */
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

static int fs_diff(int fd) {
    /* Walk the working directory; hash every file; report as created (the
       dir is wiped before each exec, so everything there is new).
       The whole event is ONE JSON line: the protocol is line-based. */
    DIR *d = opendir(WORK_DIR);
    if (!d) return 0;
    struct dirent *e;
    sbuf b;
    if (sbuf_init(&b, 8192) != 0) { closedir(d); return -1; }
    sbuf_puts(&b, "{\"event\":\"fs_diff\",\"created\":[");
    int first = 1;
    while ((e = readdir(d))) {
        if (e->d_name[0] == '.') continue;
        char path[512];
        snprintf(path, sizeof path, "%s/%s", WORK_DIR, e->d_name);
        FILE *fh = fopen(path, "rb");
        if (!fh) continue;
        sha256_ctx c; sha256_init(&c);
        unsigned char buf[65536];
        size_t n, total = 0;
        while ((n = fread(buf, 1, sizeof buf, fh)) > 0) {
            sha256_update(&c, buf, n); total += n;
        }
        fclose(fh);
        char hex[65]; sha256_hex(&c, hex);
        sbuf_printf(&b, "%s{\"path\":\"%s\",\"size\":%ld,\"sha256\":\"%s\"}",
                    first ? "" : ",", e->d_name, (long)total, hex);
        first = 0;
    }
    closedir(d);
    sbuf_puts(&b, "]}");
    sbuf_puts(&b, "\n");
    int rc = write_all(fd, b.data, b.len);
    free(b.data);
    return rc;
}

/* Best effort: the program must not be able to change the sandbox dir
   (same guarantee as the read-only /sandbox of the bwrap backend, §8.3.1). */
static void seal_sandbox(void) {
    mount(SANDBOX_DIR, SANDBOX_DIR, NULL,
          MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL);
}

/* Remove everything inside a directory (the mount point stays). */
static int wipe_dir(const char *path) {
    DIR *d = opendir(path);
    if (!d) return -1;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        char p[1024];
        snprintf(p, sizeof p, "%s/%s", path, e->d_name);
        struct stat st;
        if (lstat(p, &st) == 0 && S_ISDIR(st.st_mode)) {
            wipe_dir(p);
            rmdir(p);
        } else {
            unlink(p);
        }
    }
    closedir(d);
    return 0;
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

/* Drop the capabilities that would let the program create device nodes,
   load modules or touch the kernel. PR_SET_NO_NEW_PRIVS stops it from
   getting them back through a setuid binary. */
static void drop_dangerous_caps(void) {
    static const int drop[] = {
        CAP_MKNOD, CAP_SYS_MODULE, CAP_SYS_RAWIO, CAP_SYS_PTRACE,
        CAP_SYS_ADMIN, CAP_NET_ADMIN, CAP_NET_RAW,
    };
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    for (size_t i = 0; i < sizeof drop / sizeof drop[0]; i++)
        prctl(PR_CAPBSET_DROP, drop[i], 0, 0, 0);

    struct __user_cap_header_struct hdr;
    struct __user_cap_data_struct data[2];
    memset(&hdr, 0, sizeof hdr);
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    hdr.pid = 0;
    memset(data, 0, sizeof data);
    /* Read the current sets, then clear the dangerous bits. */
    if (syscall(SYS_capget, &hdr, data) != 0) return;
    for (size_t i = 0; i < sizeof drop / sizeof drop[0]; i++) {
        int c = drop[i];
        if (c < 32) {
            data[0].effective &= ~(1ULL << c);
            data[0].permitted &= ~(1ULL << c);
            data[0].inheritable &= ~(1ULL << c);
        } else {
            data[1].effective &= ~(1ULL << (c - 32));
            data[1].permitted &= ~(1ULL << (c - 32));
            data[1].inheritable &= ~(1ULL << (c - 32));
        }
    }
    syscall(SYS_capset, &hdr, data);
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

static int handle_exec(int fd, const char *line) {
    long timeout_s = json_long(line, "timeout_s");
    long memory_mb = json_long(line, "memory_mb");
    long max_proc  = json_long(line, "max_processes");

    /* argv: NUL-packed base64 */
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
        argv_blob[argv_len] = 0;   /* the decoded argv is NOT NUL-packed */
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

    /* Program name: the base name of argv[0] (the host sends
       /sandbox/<name>). The program itself lives in /sandbox. */
    const char *slash = strrchr(argv[0], '/');
    const char *prog_name = slash ? slash + 1 : argv[0];
    if (!name_is_safe(prog_name, strlen(prog_name))) {
        fprintf(stderr, "agent: nome de programa inseguro\n");
        free(argv_blob);
        return -1;
    }
    char prog_path[512];
    snprintf(prog_path, sizeof prog_path, "%s/%s", SANDBOX_DIR, prog_name);
    argv[0] = prog_path;

    mkdir(SANDBOX_DIR, 0755);
    mkdir(WORK_DIR, 0755);

    /* Program bytes: over vsock, or from the read-only input disk. */
    const char *pb = NULL;
    size_t pbn = 0;
    int have_b64 = json_str_span(line, "program_b64", &pb, &pbn) == 0 && pbn > 0;
    if (have_b64) {
        unsigned char *prog = malloc(pbn);
        if (!prog) { free(argv_blob); return -1; }
        long pn = b64_decode(pb, pbn, prog);
        int w = write_file(prog_path, prog, (size_t)pn, 0755);
        free(prog);
        if (w != 0) {
            fprintf(stderr, "agent: falha a escrever o programa em %s\n", prog_path);
            free(argv_blob);
            return -1;
        }
    } else {
        char on_disk[512];
        snprintf(on_disk, sizeof on_disk, "/inputs/%s", prog_name);
        if (access(on_disk, R_OK) != 0) {
            fprintf(stderr, "agent: programa '%s' não encontrado\n", prog_name);
            send_event(fd, "{\"event\":\"error\",\"message\":\"program not found\"}");
            free(argv_blob);
            return -1;
        }
        if (copy_file(on_disk, prog_path) != 0) {
            fprintf(stderr, "agent: falha a copiar o programa de %s\n", on_disk);
            free(argv_blob);
            return -1;
        }
    }

    /* Input files: over vsock (inputs_b64). */
    const char *ib = NULL;
    size_t ibn = 0;
    if (json_str_span(line, "inputs_b64", &ib, &ibn) == 0 && ibn > 0) {
        if (write_inputs(ib, ibn) != 0) {
            fprintf(stderr, "agent: blob de entradas inválido\n");
            send_event(fd, "{\"event\":\"error\",\"message\":\"invalid inputs blob\"}");
            free(argv_blob);
            return -1;
        }
    }

    /* Fresh working directory for a clean diff. */
    wipe_dir(WORK_DIR);
    mkdir(WORK_DIR, 0755);
    seal_sandbox();

    int outp[2], errp[2];
    if (pipe(outp) || pipe(errp)) { free(argv_blob); return -1; }

    pid_t pid = fork();
    if (pid == 0) {
        /* child: rlimits then exec */
        struct rlimit rl;
        if (memory_mb > 0) {
            rl.rlim_cur = rl.rlim_max = (rlim_t)memory_mb * 1024 * 1024;
            setrlimit(RLIMIT_AS, &rl);
        }
        if (max_proc > 0) {
            rl.rlim_cur = rl.rlim_max = (rlim_t)max_proc;
            setrlimit(RLIMIT_NPROC, &rl);
        }
        if (timeout_s > 0) {
            rl.rlim_cur = rl.rlim_max = (rlim_t)(timeout_s + 5);
            setrlimit(RLIMIT_CPU, &rl);
        }
        rl.rlim_cur = rl.rlim_max = 1024;
        setrlimit(RLIMIT_NOFILE, &rl);
        dup2(outp[1], STDOUT_FILENO);
        dup2(errp[1], STDERR_FILENO);
        close(outp[0]); close(outp[1]);
        close(errp[0]); close(errp[1]);
        if (chdir(WORK_DIR) != 0) _exit(126);
        drop_dangerous_caps();
        execv(argv[0], argv);
        _exit(127);
    }
    close(outp[1]); close(errp[1]);
    free(argv_blob);

    int status = 0;
    unsigned char buf[8192];
    ssize_t r;
    /* simple drain loop: streams until both pipes close and child exits */
    int out_open = 1, err_open = 1;
    while (out_open || err_open) {
        if (out_open) {
            r = read(outp[0], buf, sizeof buf);
            if (r > 0) send_data_event(fd, "stdout", buf, (size_t)r);
            else if (r == 0) out_open = 0;
        }
        if (err_open) {
            r = read(errp[0], buf, sizeof buf);
            if (r > 0) send_data_event(fd, "stderr", buf, (size_t)r);
            else if (r == 0) err_open = 0;
        }
        if (waitpid(pid, &status, WNOHANG) == pid) {
            /* drain remaining output */
            while ((r = read(outp[0], buf, sizeof buf)) > 0)
                send_data_event(fd, "stdout", buf, (size_t)r);
            while ((r = read(errp[0], buf, sizeof buf)) > 0)
                send_data_event(fd, "stderr", buf, (size_t)r);
            break;
        }
    }
    close(outp[0]); close(errp[0]);

    long code = 0;
    if (WIFEXITED(status)) code = WEXITSTATUS(status);
    else if (WIFSIGNALED(status)) code = 128 + WTERMSIG(status);
    char result[96];
    snprintf(result, sizeof result, "{\"event\":\"result\",\"exit_code\":%ld}", code);
    send_event(fd, result);
    fs_diff(fd);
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
    int ls = socket(AF_VSOCK, SOCK_STREAM, 0);
    if (ls < 0) { perror("vsock socket"); return 1; }
    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof addr);
    addr.svm_family = AF_VSOCK;
    addr.svm_port = VSOCK_PORT;
    addr.svm_cid = VMADDR_CID_ANY;
    if (bind(ls, (struct sockaddr *)&addr, sizeof addr) < 0 || listen(ls, 1) < 0) {
        perror("vsock bind/listen");
        return 1;
    }
    for (;;) {
        int conn = accept(ls, NULL, NULL);
        if (conn < 0) continue;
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
    /* sha256("abc") known vector */
    sha256_ctx c; char hex[65];
    sha256_init(&c);
    sha256_update(&c, "abc", 3);
    sha256_hex(&c, hex);
    CHECK(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);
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
