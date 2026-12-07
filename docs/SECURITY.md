# SandboxLab security model

## What SandboxLab protects (bwrap backend, level 1)

- **Filesystem:** read-only root mount; writes only in a disposable temp
  workdir. Nothing persists except the report.
- **Network:** off by default (`--unshare-net`); any access must be
  requested explicitly by a profile.
- **Processes:** own PID namespace, limits via cgroups/rlimits, and
  `--die-with-parent` ensures the tree dies at the end.
- **Capabilities:** `--cap-drop ALL` removes all Linux capabilities.
- **Program output:** treated as untrusted — sanitized, truncated, and
  marked `untrusted: true` in the report.

## Loopback networking and proxy-log

- `loopback` creates an isolated network namespace with no external
  interfaces and a working `127.0.0.1`. Temporary setup capabilities are
  removed before the relay and the payload start.
- `proxy-log` uses a per-run broker reachable only through an explicitly
  mounted Unix socket. The payload has no external interfaces; a loopback
  relay forwards HTTP/CONNECT to the broker. The host network is never
  shared.
- The broker applies destination policy, limits and timeouts, and records
  destination, port, protocol and bytes. Direct DNS/UDP and connections
  that ignore the proxy have no external route. Applications that do not
  honour the proxy simply do not get that access.

## Fail closed

If the machine cannot guarantee the level required by the profile,
SandboxLab **refuses to execute** (exit code 3). It never degrades
silently; when a weaker mechanism is used out of necessity (e.g. rlimits
instead of cgroups), that is recorded in `monitors_unavailable` in the
report.

## What SandboxLab does NOT protect (be honest with yourself)

1. **Kernel exploits.** bwrap relies on Linux kernel namespaces; a kernel
   exploit can escape. For unknown/hostile malware, use a profile with
   `min_isolation_level = 0` (microVM) or a full VM.
2. **Advanced malware** with anti-analysis techniques may simply not show
   malicious behaviour inside the sandbox. The report provides
   **evidence and heuristic risk**, never a "safe" verdict.
3. **Hardware side channels** (Spectre/Meltdown and similar) are not
   mitigated by process sandboxes.
4. **Data reachable over the network**, if you use a profile with active
   networking (the report always warns about this).
5. Level 4 (temp dir + rlimits) **is not a sandbox** and only exists
   behind `--allow-weak-isolation`.

## SandboxLab's own surface

- Never runs as root (refuses when `euid == 0`).
- Commands are built as lists, never `shell=True`.
- User environment variables do not enter the sandbox (allowlist).
- File names and paths are sanitized (no `..`, no symlinks to outside).
- The probe cache and reports live in platform data dirs
  (`~/.local/share/sandboxlab/` on Linux).

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private vulnerability
reporting for this repository
(**Security → Report a vulnerability**), or contact the maintainer
privately. Include SandboxLab version, backend/profile used, and a minimal
reproduction if you have one. Reports are acknowledged and fixed before
public disclosure whenever possible.
