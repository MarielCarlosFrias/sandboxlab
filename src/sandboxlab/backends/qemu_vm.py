"""QEMU microVM backend — level 0, the strongest isolation (spec §8.1).

OPTIONAL and OFF by default: only usable after `sandboxlab vm install`
(kernel + Alpine rootfs + agent image, downloaded with explicit consent and
SHA-256 verification). Without the image this backend reports unavailable
and the core fails closed (exit 3) — it NEVER silently falls back to bwrap.

Design per §8.1:
- boot direct from kernel (-kernel/-initrd), -nodefaults, -nic none
- machine microvm with KVM (Linux) / q35 with WHPX (Windows)
- disposable write disk (-snapshot); inputs delivered on a read-only disk
- the agent inside the VM speaks JSON lines over virtio-vsock

Transport note (D24): the `microvm` machine has no PCI bus unless `pcie=on`
is set, so the vsock device is attached over **virtio-mmio** there
(`vhost-vsock-device`) and over **PCI** on q35/Windows
(`vhost-vsock-pci`). The guest kernel therefore needs virtio-vsock support
(builtin or module) — `vm install --from-local` refuses to build an image
whose kernel cannot speak vsock (fail closed, §2.1).
"""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import time
from pathlib import Path

from ..core.config import vm_dir
from ..core.errors import IsolationUnavailableError, InternalError
from ..core.models import Capabilities, Profile, Report, RunRequest
from .base import RawResult, RunContext
from typing import Any

VSOCK_PORT = 5252
AGENT_BOOT_TIMEOUT_S = 15
#: Timeout for a single send/receive with the agent (the request may be
#: several megabytes long).
AGENT_IO_TIMEOUT_S = 60

#: Guest layout — identical to the bwrap sandbox (§8.3.1).
SANDBOX_DIR = "/sandbox"
WORK_DIR = "/work"


def qemu_binary() -> str | None:
    return shutil.which("qemu-system-x86_64")


def image_dir(caps: Capabilities) -> Path | None:
    """Installed image dir (must contain image.json); None otherwise."""
    base = vm_dir()
    if not base.is_dir():
        return None
    images = [c for c in base.iterdir() if (c / "image.json").is_file()]
    if not images:
        return None
    # The most recent installation wins (several versions can coexist).
    try:
        images.sort(key=lambda c: c.stat().st_mtime, reverse=True)
    except OSError:
        images.sort()
    return images[0]


def initrd_path(img: Path) -> Path:
    """The initramfs of an installed image.

    Locally built images use `initrd.img` (D23); published archives may
    use `initrd`. Both are accepted, the local name first.
    """
    for name in ("initrd.img", "initrd"):
        candidate = img / name
        if candidate.is_file():
            return candidate
    return img / "initrd.img"


def build_qemu_command(
    req: RunRequest,
    ctx: RunContext,
    profile: Profile,
    caps: Capabilities,
    img: Path,
    guest_cid: int,
    input_disk: Path | None = None,
    console_log: Path | None = None,
) -> list[str]:
    """Pure, unit-testable argv for the VM boot (spec §8.1.2)."""
    memory_mb = max(64, min(req.memory_mb or 256, 2048))
    cpus = max(1, min(caps.cpu_count or 1, 4))
    microvm = caps.vm_accel == "kvm"
    if microvm:
        # `microvm` has no PCI bus: the vsock device goes over virtio-mmio.
        machine = ["-machine", "microvm,accel=kvm", "-cpu", "host"]
        vsock_device = f"vhost-vsock-device,guest-cid={guest_cid}"
    else:  # whpx or none (TCG fallback is only for local testing)
        machine = ["-machine", "q35", "-accel", "whpx"]
        if caps.vm_accel == "none":
            machine = ["-machine", "q35"]
        vsock_device = f"vhost-vsock-pci,guest-cid={guest_cid}"

    cmd = [
        "qemu-system-x86_64",
        *machine,
        "-nodefaults",
        "-nic", "none",
        "-kernel", str(img / "vmlinuz"),
        "-initrd", str(initrd_path(img)),
        "-append", "console=ttyS0 quiet rdinit=/init",
        "-m", f"{memory_mb}",
        "-smp", f"{cpus}",
        # -cpu host on KVM: without it QEMU emulates a generic CPU model and
        # the boot is measurably slower (boot_ms target < 1.5 s, §8.1.2).
        "-cpu", "host",
        "-snapshot",
        "-device", vsock_device,
        "-display", "none",
    ]
    if (img / "rootfs.img").is_file():
        # full image (Alpine rootfs layout) — drive carries the root
        cmd += [
            "-drive",
            f"file={img / 'rootfs.img'},format=raw,readonly=on,if=virtio",
        ]
    if input_disk is not None:
        # Read-only disk with the program + inputs (§8.1.2). On microvm the
        # disk is a virtio-mmio device; on q35 it is a PCI virtio-blk.
        if microvm:
            cmd += [
                "-drive",
                f"file={input_disk},format=raw,readonly=on,if=none,id=inputs",
                "-device", "virtio-blk-device,drive=inputs",
            ]
        else:
            cmd += [
                "-drive",
                f"file={input_disk},format=raw,readonly=on,if=virtio,serial=inputs",
            ]
    # The guest console is the only diagnostic channel: keep it in a file
    # on the HOST (never inside the guest) so a boot failure is explainable.
    if console_log is not None:
        cmd += ["-serial", f"file:{console_log}"]
    else:
        cmd += ["-serial", "none"]
    return cmd


def guest_cid_for(run_id: str) -> int:
    """Stable, collision-resistant CID in the valid 3..65535 range."""
    return 3 + (int(run_id, 16) % 65530)


def run_id_from_workdir(name: str) -> str:
    """Original run id from a temp workdir name.

    ``tempfile.mkdtemp(prefix="sandboxlab-<run_id>-")`` appends its own
    random suffix, so the name is `sandboxlab-<run_id>-<8 chars>`.
    """
    rest = name.removeprefix("sandboxlab-")
    head = rest.split("-", 1)[0]
    return head or rest


def reserve_guest_cid(run_id: str) -> tuple[int, object]:
    """Reserve a CID for this run, atomically.

    Two microVMs running at the same time would clash on the same CID
    (the host would reach the wrong guest). The lock file keeps one CID
    per running VM; the returned handle must stay open until the VM dies.
    """
    try:
        import fcntl
    except ImportError:  # pragma: no cover - Windows
        return guest_cid_for(run_id), None
    base = int(run_id, 16)
    lock_dir = vm_dir() / "cid-locks"
    try:
        lock_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise InternalError(f"Não consegui criar {lock_dir}: {exc}") from exc
    for attempt in range(64):
        cid = 3 + ((base + attempt * 7919) % 65530)
        handle = open(lock_dir / f"{cid}.lock", "w", encoding="utf-8")
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            handle.close()
            continue
        return cid, handle
    raise InternalError(
        "Não foi possível reservar um CID livre para a microVM (64 tentativas)."
    )


def release_guest_cid(handle: object) -> None:
    if handle is None:
        return
    try:
        handle.close()  # type: ignore[attr-defined]
    except OSError:  # pragma: no cover - defensive
        pass


class VsockAgent:
    """JSON-lines client for the in-VM agent (spec §8.1.3)."""

    def __init__(self, sock: socket.socket) -> None:
        self._sock = sock
        self._buf = b""

    def send(self, message: dict) -> None:
        self._sock.sendall(
            (json.dumps(message, ensure_ascii=False) + "\n").encode("utf-8")
        )

    def recv(self, timeout_s: float) -> dict | None:
        """Read one JSON event. Malformed lines are skipped, not fatal."""
        self._sock.settimeout(timeout_s)
        deadline = time.monotonic() + timeout_s
        skipped = 0
        while b"\n" not in self._buf:
            try:
                chunk = self._sock.recv(65536)
            except (socket.timeout, OSError):
                return None
            if not chunk:
                return None
            self._buf += chunk
            if len(self._buf) > 64 * 1024 * 1024:
                return None
        while True:
            line, _, self._buf = self._buf.partition(b"\n")
            try:
                data = json.loads(line.decode("utf-8", errors="replace"))
            except ValueError:
                skipped += 1
                if skipped > 100 or time.monotonic() > deadline:
                    return None
                continue
            if isinstance(data, dict):
                return data
            skipped += 1
            if skipped > 100 or time.monotonic() > deadline:
                return None


def connect_agent(guest_cid: int, timeout_s: float = AGENT_BOOT_TIMEOUT_S) -> VsockAgent:
    """Connect to the agent inside the VM; measures boot time."""
    t0 = time.monotonic()
    deadline = t0 + timeout_s
    last_err: OSError | None = None
    while time.monotonic() < deadline:
        try:
            sock = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
            sock.settimeout(1.0)
            sock.connect((guest_cid, VSOCK_PORT))
            # The request can be megabytes long (program + inputs in
            # base64): the socket timeout has to cover the whole exchange.
            sock.settimeout(AGENT_IO_TIMEOUT_S)
            return VsockAgent(sock)
        except OSError as exc:  # VM still booting
            last_err = exc
            time.sleep(0.1)
    raise InternalError(
        f"O agente dentro da VM não respondeu em {timeout_s:.0f} s "
        f"(último erro: {last_err})."
    )


def console_tail(path: Path | None, limit: int = 800) -> str:
    """Last lines of the guest console log (diagnostics for boot failures)."""
    if path is None or not path.is_file():
        return ""
    try:
        data = path.read_bytes()
    except OSError:
        return ""
    text = data.decode("utf-8", errors="replace").strip()
    if not text:
        return ""
    if len(text) > limit:
        text = "…" + text[-limit:]
    return text


class QemuVmBackend:
    name = "qemu-microvm"
    isolation_level = 0

    def is_available(self, caps: Capabilities) -> bool:
        if not caps.vm_installed:
            return False
        if caps.vm_accel not in ("kvm", "whpx"):
            return False
        return qemu_binary() is not None

    def _require_ready(self, caps: Capabilities) -> Path:
        if caps.vm_accel not in ("kvm", "whpx"):
            raise IsolationUnavailableError(
                "Sem aceleração de VM (KVM no Linux, WHPX no Windows)."
            )
        if qemu_binary() is None:
            raise IsolationUnavailableError(
                "Falta o qemu-system-x86_64 (ex.: sudo apt install "
                "qemu-system-x86)."
            )
        img = image_dir(caps)
        if img is None:
            raise IsolationUnavailableError(
                "A imagem da microVM não está instalada. Corre: "
                "sandboxlab vm install"
            )
        return img

    def execute(
        self,
        req: RunRequest,
        caps: Capabilities,
        profile: Profile,
        report: Report,
        settings: Any = None,
    ) -> Report:
        img = self._require_ready(caps)

        workdir = ctx_workdir(report.run_id)
        try:
            boot_ms, raw, fs_entries = self._run_in_vm(req, workdir, img, caps)

            from ..core.models import FileDiff, FileEntry
            from ..report.builder import finish_report

            report.duration_ms = raw.wall_time_ms
            report.vm = {
                "image_version": _image_version(img),
                "boot_ms": boot_ms,
            }
            ctx = _ctx_for(workdir)
            # D42: what the host launched (qemu argv) belongs in the report.
            if getattr(self, "_launched_command", None):
                ctx.extra["command"] = list(self._launched_command)
            if getattr(self, "_image_dir", ""):
                ctx.extra["image_dir"] = self._image_dir
            # The agent computes the fs diff INSIDE the VM (§8.1.3): pass it
            # as an override so the builder doesn't try to diff host dirs.
            ctx.extra["fs_diff_override"] = FileDiff(
                created=[
                    FileEntry(
                        path=str(e.get("path", "")),
                        size_bytes=int(e.get("size", 0)),
                        sha256=str(e.get("sha256", "")),
                    )
                    for e in fs_entries
                ],
            )
            return finish_report(report, raw, req, profile, ctx)
        finally:
            if not req.keep:
                shutil.rmtree(workdir, ignore_errors=True)

    def _run_in_vm(self, req: RunRequest, workdir: Path, img: Path, caps: Capabilities):
        import base64

        from ..monitor.resources import ResourceSampler
        from ..vm.protocol import ProtocolError, build_exec_message, safe_member_name

        run_id = run_id_from_workdir(workdir.name)
        cid, cid_handle = reserve_guest_cid(run_id)
        input_disk = self._build_input_disk(req, workdir)
        console_log = workdir / "console.log"
        cmd = build_qemu_command(
            req, _ctx_for(workdir), _profile_placeholder(), caps, img, cid,
            input_disk, console_log,
        )
        # D42: the replay block records what the HOST launched (the guest
        # command itself lives inside the VM and is not reproducible here).
        self._launched_command = list(cmd)
        self._image_dir = str(img)
        t0 = time.monotonic()
        proc = subprocess.Popen(
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            start_new_session=True,
        )
        agent: VsockAgent | None = None
        raw: RawResult | None = None
        fs_entries: list[dict] = []
        try:
            try:
                agent = connect_agent(cid)
            except InternalError as exc:
                raise InternalError(
                    f"{exc.message}\n"
                    f"Últimas linhas da consola do guest:\n{console_tail(console_log)}"
                ) from exc
            boot_ms = int((time.monotonic() - t0) * 1000)
            # Program delivery: read-only disk when mtools exists (§8.1.2);
            # otherwise base64 over vsock (size-capped, D23). Input files
            # always travel over vsock (inputs_b64).
            prog_name = safe_member_name(req.binary.name)
            argv = [f"{SANDBOX_DIR}/{prog_name}", *req.args]
            inputs: list[tuple[str, bytes]] = []
            for f in req.input_files:
                inputs.append((safe_member_name(f.name), f.read_bytes()))
            program = None
            if input_disk is None:
                program = req.binary.read_bytes()
                if len(program) > 8 * 1024 * 1024:
                    raise InternalError(
                        "Programa > 8 MB: sem mtools, a entrega por vsock "
                        "está limitada a 8 MB (instala o pacote 'mtools')."
                    )
            try:
                message = build_exec_message(
                    argv,
                    program=program,
                    inputs=inputs,
                    limits={
                        "timeout_s": req.timeout_s,
                        "memory_mb": req.memory_mb,
                        "max_processes": req.max_processes,
                    },
                )
            except ProtocolError as exc:
                raise InternalError(str(exc)) from exc
            agent.send(message)

            out = b""
            err = b""
            exit_code = None
            syscalls: list[str] = []
            agent_error: str | None = None
            fs_deadline: float | None = None
            with ResourceSampler(proc.pid) as sampler:
                deadline = req.timeout_s + 5
                while time.monotonic() - t0 < deadline:
                    wait = max(0.2, deadline - (time.monotonic() - t0))
                    if fs_deadline is not None:
                        wait = min(wait, max(0.2, fs_deadline - time.monotonic()))
                    msg = agent.recv(timeout_s=wait)
                    if msg is None:
                        if fs_deadline is not None and time.monotonic() < fs_deadline:
                            continue  # the fs diff is still on its way
                        break
                    event = msg.get("event")
                    if event in ("stdout", "stderr"):
                        try:
                            chunk = base64.b64decode(msg.get("data_b64", ""))
                        except (ValueError, TypeError):
                            chunk = b""
                        if event == "stdout":
                            out += chunk
                        else:
                            err += chunk
                    elif event == "result":
                        exit_code = msg.get("exit_code")
                        # The fs diff comes right after the result: keep
                        # reading for a moment instead of dropping it.
                        fs_deadline = time.monotonic() + 2.0
                    elif event == "fs_diff":
                        fs_entries = list(msg.get("created", []))
                        break
                    elif event == "syscalls":
                        syscalls = [str(s) for s in msg.get("blocked", [])]
                    elif event == "error":
                        agent_error = str(msg.get("message", "erro desconhecido"))
                        break
            timed_out = exit_code is None and agent_error is None
            if agent_error is not None:
                raise InternalError(
                    f"O agente da microVM reportou um erro: {agent_error}\n"
                    f"Consola do guest:\n{console_tail(console_log)}"
                )
            if timed_out:
                _kill(proc)
                exit_code = None
            raw = RawResult(
                exit_code=exit_code,
                signal=None,
                timed_out=timed_out,
                stdout=out,
                stderr=err,
                wall_time_ms=int((time.monotonic() - t0) * 1000),
                cpu_time_ms=sampler.cpu_time_ms,
                peak_memory_mb=sampler.peak_memory_mb,
                processes=sampler.max_processes,
                syscalls_blocked=syscalls,
                monitors_unavailable=[
                    "recursos medidos no processo QEMU (árvore da VM), não "
                    "dentro do guest",
                ],
            )
            return boot_ms, raw, fs_entries
        finally:
            _kill(proc)
            release_guest_cid(cid_handle)

    def _build_input_disk(self, req: RunRequest, workdir: Path) -> Path | None:
        """Read-only FAT disk with the program + inputs (needs mtools)."""
        if shutil.which("mcopy") is None:
            return None
        disk = workdir / "inputs.vfat"
        size_mb = 8
        with disk.open("wb") as fh:
            fh.seek(size_mb * 1024 * 1024 - 1)
            fh.write(b"\0")
        subprocess.run(
            ["mkfs.vfat", str(disk)], capture_output=True, timeout=30
        )
        files = [req.binary, *req.input_files]
        mcopy = subprocess.run(
            ["mcopy", "-i", str(disk), "-n", *[str(f) for f in files], "::/"],
            capture_output=True, timeout=60,
        )
        if mcopy.returncode != 0:
            raise InternalError(
                "Falha a criar o disco de entradas da VM (mcopy): "
                + mcopy.stderr.decode("utf-8", errors="replace")[:200]
            )
        return disk


def _kill(proc: subprocess.Popen) -> None:
    try:
        proc.kill()
    except OSError:
        pass


def ctx_workdir(run_id: str) -> Path:
    import tempfile

    return Path(tempfile.mkdtemp(prefix=f"sandboxlab-{run_id}-"))


def _ctx_for(workdir: Path) -> RunContext:
    return RunContext(
        run_id=run_id_from_workdir(workdir.name),
        workdir=workdir,
        sandbox_dir=workdir / "input",
        writable_dir=workdir / "work",
    )


def _profile_placeholder():
    from ..core.models import Profile

    return Profile(name="vm-paranoico")


def _image_version(img: Path) -> str:
    try:
        data = json.loads((img / "image.json").read_text(encoding="utf-8"))
        return str(data.get("version", "unknown"))
    except (OSError, ValueError):
        return "unknown"
