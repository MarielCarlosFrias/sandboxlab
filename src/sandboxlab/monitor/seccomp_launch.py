"""Apply a static seccomp-BPF denylist, then exec the payload.

This is deliberately not SECCOMP_USER_NOTIF: all decisions are fixed before
exec and the kernel enforces them without a privileged supervisor in the host.
"""

from __future__ import annotations

import ctypes
import errno
import os
import sys

SCMP_ACT_ALLOW = 0x7FFF0000
SCMP_ACT_ERRNO_EP = 0x00050000
PR_SET_NO_NEW_PRIVS = 38
PR_GET_NO_NEW_PRIVS = 39
PR_GET_SECCOMP = 21

_LIB = None
_LIBC = None

REQUIRED_DENY = ("unshare", "mount", "bpf", "setns", "pivot_root")
OPTIONAL_DENY = (
    "chroot",
    "umount",
    "umount2",
    "move_mount",
    "open_tree",
    "mount_setattr",
    "fsopen",
    "fsconfig",
    "fsmount",
    "fspick",
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "kexec_load",
    "kexec_file_load",
    "init_module",
    "finit_module",
    "delete_module",
    "iopl",
    "ioperm",
    "perf_event_open",
    "userfaultfd",
    "keyctl",
    "add_key",
    "request_key",
)


def _load_libraries():
    """Load libseccomp lazily so importing this module on Windows is safe.

    The launcher is Linux-only and runs as a subprocess; importing it must
    not fail test collection on hosts without libseccomp.so.2.
    """
    lib = ctypes.CDLL("libseccomp.so.2", use_errno=True)
    libc = ctypes.CDLL(None, use_errno=True)
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.restype = None
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    lib.seccomp_rule_add.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_int,
        ctypes.c_uint,
    ]
    lib.seccomp_rule_add.restype = ctypes.c_int
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_load.restype = ctypes.c_int
    libc.prctl.argtypes = [
        ctypes.c_int,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
    libc.prctl.restype = ctypes.c_int
    return lib, libc


def _fail(message: str) -> None:
    print(f"seccomp-launch: {message}", file=sys.stderr, flush=True)
    raise SystemExit(126)


def _check(operation: str, result: int) -> None:
    if result < 0:
        _fail(f"{operation}: {os.strerror(-result)} ({result})")


def _prctl(option: int, value: int = 0) -> int:
    result = _LIBC.prctl(option, value, 0, 0, 0)
    if result < 0:
        error = ctypes.get_errno()
        _fail(f"prctl({option}): {os.strerror(error)}")
    return result


def apply_filter() -> None:
    """Install the filter and prove NNP/filter mode before returning."""
    global _LIB, _LIBC
    _LIB, _LIBC = _load_libraries()
    lib = _LIB
    context = lib.seccomp_init(SCMP_ACT_ALLOW)
    if not context:
        _fail("seccomp_init failed")
    try:
        for name in REQUIRED_DENY + OPTIONAL_DENY:
            number = lib.seccomp_syscall_resolve_name(name.encode("ascii"))
            if number < 0:
                if name in REQUIRED_DENY:
                    _fail(f"syscall essencial desconhecida: {name}")
                continue
            _check(
                f"seccomp_rule_add({name})",
                lib.seccomp_rule_add(
                    context, SCMP_ACT_ERRNO_EP | errno.EPERM, number, 0
                ),
            )
        _prctl(PR_SET_NO_NEW_PRIVS, 1)
        _check("seccomp_load", lib.seccomp_load(context))
    finally:
        lib.seccomp_release(context)
    if _prctl(PR_GET_NO_NEW_PRIVS) != 1:
        _fail("NoNewPrivs não ficou ativo")
    if _prctl(PR_GET_SECCOMP) != 2:
        _fail("modo filter seccomp não ficou ativo")


def main() -> None:
    if len(sys.argv) < 3 or sys.argv[1] != "--":
        _fail("uso: seccomp_launch.py -- COMANDO [ARGS...]")
    apply_filter()
    command = sys.argv[2:]
    try:
        os.execvp(command[0], command)
    except OSError as exc:
        _fail(f"execvp({command[0]}): {exc}")


if __name__ == "__main__":
    main()
