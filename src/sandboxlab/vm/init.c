/*
 * init.c — PID 1 of the SandboxLab microVM (spec §8.1.2).
 *
 * Booted via rdinit=/init from the initramfs. Mounts the minimal pseudo
 * filesystems, tries to mount the read-only input disk (virtio), then runs
 * the agent in the foreground. When the agent exits the VM powers off.
 *
 * Build: gcc -static -O2 -o init init.c
 */
#define _GNU_SOURCE
#include <signal.h>
#include <errno.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>

static void m(const char *src, const char *dir, const char *type,
              unsigned long flags) {
    mkdir(dir, 0755);
    /* best-effort: failure here is logged but never fatal */
    if (mount(src, dir, type, flags, 0) != 0)
        printf("init: mount %s falhou (continua)\n", dir);
}

static int ninep_requested(void) {
    char cmdline[4096];
    FILE *fh = fopen("/proc/cmdline", "r");
    if (!fh) return 0;
    size_t got = fread(cmdline, 1, sizeof cmdline - 1, fh);
    fclose(fh);
    cmdline[got] = 0;
    return strstr(cmdline, "sandboxlab_9p=1") != NULL;
}

static void mount_9p_or_poweroff(const char *tag, const char *dir) {
    mkdir(dir, 0755);
    if (mount(tag, dir, "9p", MS_RDONLY | MS_NOSUID | MS_NODEV,
              "trans=virtio,version=9p2000.L") == 0)
        return;
    /* A requested export must never turn into an implicit legacy run. */
    printf("init: FALHA mount 9p %s em %s: %s\n", tag, dir, strerror(errno));
    reboot(RB_POWER_OFF);
    _exit(1);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);

    m("proc", "/proc", "proc", 0);
    m("sysfs", "/sys", "sysfs", 0);
    m("devtmpfs", "/dev", "devtmpfs", 0);
    m("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV);
    m("tmpfs", "/work", "tmpfs", MS_NOSUID | MS_NODEV);
    m("tmpfs", "/sandbox", "tmpfs", MS_NOSUID | MS_NODEV);

    mkdir("/work", 0755);
    mkdir("/inputs", 0755);
    /* read-only input disk (virtio first disk) — optional (§8.1.2) */
    m("/dev/vda", "/inputs", "vfat", MS_RDONLY);

    if (ninep_requested()) {
        mount_9p_or_poweroff("hostusr", "/usr");
        mount_9p_or_poweroff("payload", "/sandbox");
        mount_9p_or_poweroff("bundle", "/bundle");
    }

    pid_t pid = fork();
    if (pid == 0) {
        execl("/agent", "agent", (char *)0);
        _exit(127);
    }
    int status = 0;
    waitpid(pid, &status, 0);

    sync();
    reboot(RB_POWER_OFF);
    return 0;
}
