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

import hashlib
import json
import os
import shutil
import signal
import socket
import subprocess
import time
from pathlib import Path
from typing import Any

from ..core.config import vm_dir
from ..core.errors import InternalError, InvalidRequestError, IsolationUnavailableError
from ..core.models import Capabilities, Profile, Report, RunRequest
from .base import RawResult, RunContext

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
        "-nic",
        "none",
        "-kernel",
        str(img / "vmlinuz"),
        "-initrd",
        str(initrd_path(img)),
        "-append",
        "console=ttyS0 quiet rdinit=/init",
        "-m",
        f"{memory_mb}",
        "-smp",
        f"{cpus}",
        "-snapshot",
        "-device",
        vsock_device,
        "-display",
        "none",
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
                "-device",
                "virtio-blk-device,drive=inputs",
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


def _cid_seed(run_id: str) -> int:
    """Digest any run id (not just hexadecimal) into a stable integer."""
    return int.from_bytes(
        hashlib.sha256(str(run_id).encode("utf-8")).digest()[:8], "big"
    )


def guest_cid_for(run_id: str) -> int:
    """Stable, collision-resistant CID in the valid 3..65535 range."""
    return 3 + (_cid_seed(run_id) % 65530)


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
    base = _cid_seed(run_id)
    lock_dir = vm_dir() / "cid-locks"
    try:
        lock_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise InternalError(f"Não consegui criar {lock_dir}: {exc}") from exc
    for attempt in range(64):
        cid = 3 + ((base + attempt * 7919) % 65530)
        handle = open(  # noqa: SIM115 -- lock fica aberto até release_guest_cid
            lock_dir / f"{cid}.lock", "w", encoding="utf-8"
        )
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


class _AgentCancelled(Exception):
    """Internal control flow: cancellation before a result event."""


def _cancelled(event: Any) -> bool:
    return event is not None and bool(event.is_set())


class VsockAgent:
    """JSON-lines client for the in-VM agent (spec §8.1.3)."""

    def __init__(self, sock: socket.socket) -> None:
        self._sock = sock
        self._buf = b""
        self.closed = False
        self.last_error: str | None = None

    def send(
        self,
        message: dict,
        timeout_s: float = AGENT_IO_TIMEOUT_S,
        cancel_event: Any = None,
    ) -> None:
        payload = (json.dumps(message, ensure_ascii=False) + "\n").encode("utf-8")
        if cancel_event is None:
            self._sock.sendall(payload)
            return
        # Large base64 requests can block in sendall for a full minute. Use
        # short sends so a UI/API cancellation is honored during delivery too.
        view = memoryview(payload)
        deadline = time.monotonic() + timeout_s
        while view:
            if _cancelled(cancel_event):
                raise _AgentCancelled()
            if time.monotonic() >= deadline:
                raise InternalError(
                    "Timeout a enviar o pedido para o agente da microVM."
                )
            self._sock.settimeout(min(0.2, max(0.001, deadline - time.monotonic())))
            try:
                sent = self._sock.send(view)
            except TimeoutError:
                continue
            except OSError as exc:
                self.closed = True
                self.last_error = str(exc)
                raise InternalError(
                    f"Ligação ao agente da microVM falhou no envio: {exc}"
                ) from exc
            if sent <= 0:
                self.closed = True
                raise InternalError(
                    "O agente da microVM fechou a ligação durante o envio."
                )
            view = view[sent:]
        self._sock.settimeout(AGENT_IO_TIMEOUT_S)

    def recv(self, timeout_s: float) -> dict | None:
        """Read one JSON event; timeout and EOF are distinguishable by .closed."""
        deadline = time.monotonic() + max(0.0, timeout_s)
        skipped = 0
        while not self.closed:
            if b"\n" in self._buf:
                line, _, self._buf = self._buf.partition(b"\n")
                try:
                    data = json.loads(line.decode("utf-8", errors="replace"))
                except ValueError:
                    data = None
                if isinstance(data, dict):
                    return data
                skipped += 1
                if skipped > 100:
                    self.last_error = "demasiadas linhas JSON inválidas"
                    self.closed = True
                    return None
                continue
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            self._sock.settimeout(remaining)
            try:
                chunk = self._sock.recv(65536)
            except TimeoutError:
                return None
            except OSError as exc:
                self.last_error = str(exc)
                self.closed = True
                return None
            if not chunk:
                self.closed = True
                self.last_error = "EOF do agente"
                return None
            self._buf += chunk
            if len(self._buf) > 64 * 1024 * 1024:
                self.last_error = "evento JSON excede 64 MiB"
                self.closed = True
                return None
        return None

    def close(self) -> None:
        # Idempotent, and deliberately does not require a real socket/fileno
        # (also makes transport fakes and already-EOF sockets safe to close).
        self.closed = True
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except (AttributeError, OSError):
            pass
        try:
            self._sock.close()
        except (AttributeError, OSError):
            pass


def connect_agent(
    guest_cid: int,
    timeout_s: float = AGENT_BOOT_TIMEOUT_S,
    cancel_event: Any = None,
) -> VsockAgent | None:
    """Connect to the agent; return None when cancellation wins the boot."""
    deadline = time.monotonic() + timeout_s
    last_err: OSError | None = None
    while time.monotonic() < deadline:
        if _cancelled(cancel_event):
            return None
        sock: socket.socket | None = None
        try:
            sock = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
            sock.settimeout(min(0.25, max(0.01, deadline - time.monotonic())))
            sock.connect((guest_cid, VSOCK_PORT))
            sock.settimeout(AGENT_IO_TIMEOUT_S)
            return VsockAgent(sock)
        except OSError as exc:  # VM still booting
            last_err = exc
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
            time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
    if _cancelled(cancel_event):
        return None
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


class _OutputCapture:
    """Bounded per-stream capture with best-effort live, bounded log files."""

    def __init__(self, run_id: str, limit: int) -> None:
        self.limit = max(0, int(limit))
        self.stdout = bytearray()
        self.stderr = bytearray()
        self.stdout_truncated = False
        self.stderr_truncated = False
        self.notes: list[str] = []
        self._files: dict[str, Any] = {"stdout": None, "stderr": None}
        try:
            from ..core.runlog import ensure_run_dir, stderr_path, stdout_path

            ensure_run_dir(run_id)
            self._files["stdout"] = open(  # noqa: SIM115 -- fechado por _close_files
                stdout_path(run_id), "wb", buffering=0
            )
            self._files["stderr"] = open(  # noqa: SIM115 -- fechado por _close_files
                stderr_path(run_id), "wb", buffering=0
            )
        except OSError as exc:
            self.notes.append(
                f"logs ao vivo indisponíveis ({exc}); saída apenas no relatório"
            )
            self._close_files()

    def _close_files(self) -> None:
        for name, fh in self._files.items():
            if fh is not None:
                try:
                    fh.close()
                except OSError:
                    pass
                self._files[name] = None

    def append(self, stream: str, chunk: bytes) -> None:
        if not chunk:
            return
        sink = self.stdout if stream == "stdout" else self.stderr
        kept = chunk[: max(0, self.limit - len(sink))]
        if len(kept) != len(chunk):
            setattr(self, f"{stream}_truncated", True)
        if kept:
            sink.extend(kept)
        fh = self._files[stream]
        if fh is not None and kept:
            try:
                fh.write(kept)  # unbuffered: visible to GUI/API immediately
            except OSError as exc:
                self.notes.append(f"log ao vivo de {stream} falhou ({exc})")
                try:
                    fh.close()
                except OSError:
                    pass
                self._files[stream] = None

    def close(self) -> None:
        self._close_files()


def _output_limit(profile: Profile, settings: Any) -> int:
    values = [int(profile.max_output_bytes)]
    configured = getattr(settings, "max_output_bytes", None)
    if configured is not None:
        values.append(int(configured))
    return max(0, min(values))


def _validate_vm_request(req: RunRequest) -> None:
    if req.binary.is_dir() or req.entrypoint:
        raise InvalidRequestError(
            "O backend qemu-microvm ainda não executa bundles/pastas nem "
            "entrypoint. Fornece um ficheiro executável; para bundles usa "
            "um backend com suporte de overlayfs."
        )
    if not req.binary.is_file():
        raise InvalidRequestError(f"O programa não é um ficheiro regular: {req.binary}")


def _cpu_limit_note(req: RunRequest) -> str | None:
    if req.cpu_percent is None:
        return None
    return (
        f"cpu_percent={req.cpu_percent}% aplicado no guest como teto aproximado "
        "de tempo CPU agregado durante o timeout (RLIMIT_CPU), não como quota "
        "instantânea de CPU; o timeout wall-clock continua a ser enforced."
    )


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
                "Falta o qemu-system-x86_64 (ex.: sudo apt install qemu-system-x86)."
            )
        img = image_dir(caps)
        if img is None:
            raise IsolationUnavailableError(
                "A imagem da microVM não está instalada. Corre: sandboxlab vm install"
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
        _validate_vm_request(req)
        img = self._require_ready(caps)

        workdir = ctx_workdir(report.run_id)
        try:
            boot_ms, raw, fs_entries = self._run_in_vm(
                req,
                workdir,
                img,
                caps,
                profile=profile,
                settings=settings,
                run_id=report.run_id,
            )

            from ..core.models import FileDiff, FileEntry
            from ..report.builder import finish_report

            report.duration_ms = raw.wall_time_ms
            report.vm = {
                "image_version": _image_version(img),
                "boot_ms": boot_ms,
            }
            ctx = _ctx_for(workdir)
            ctx.extra["program_argv"] = [f"{SANDBOX_DIR}/{req.binary.name}", *req.args]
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

    def _run_in_vm(
        self,
        req: RunRequest,
        workdir: Path,
        img: Path,
        caps: Capabilities,
        profile: Profile | None = None,
        settings: Any = None,
        run_id: str | None = None,
    ):
        import base64

        from ..monitor.resources import ResourceSampler
        from ..vm.protocol import ProtocolError, build_exec_message, safe_member_name

        _validate_vm_request(req)
        profile = profile or _profile_placeholder()
        run_id = run_id or run_id_from_workdir(workdir.name)
        timeout_s = int(req.timeout_s or profile.timeout_s or 30)
        cid, cid_handle = reserve_guest_cid(run_id)
        proc: subprocess.Popen | None = None
        agent: VsockAgent | None = None
        qemu_stderr: Any = None
        capture = _OutputCapture(run_id, _output_limit(profile, settings))
        boot_ms = 0
        exec_started: float | None = None
        sampler: ResourceSampler | None = None

        def monitors() -> list[str]:
            notes = [
                "recursos medidos no processo QEMU (árvore da VM), não dentro do guest",
                *capture.notes,
            ]
            cpu_note = _cpu_limit_note(req)
            if cpu_note:
                notes.append(cpu_note)
            return notes

        def raw_result(
            *,
            exit_code: int | None,
            signal_number: int | None = None,
            timed_out: bool = False,
            cancelled: bool = False,
        ) -> RawResult:
            wall_ms = (
                int((time.monotonic() - exec_started) * 1000) if exec_started else 0
            )
            return RawResult(
                exit_code=exit_code,
                signal=signal_number,
                timed_out=timed_out,
                cancelled=cancelled,
                stdout=bytes(capture.stdout),
                stderr=bytes(capture.stderr),
                stdout_truncated=capture.stdout_truncated,
                stderr_truncated=capture.stderr_truncated,
                wall_time_ms=wall_ms,
                cpu_time_ms=sampler.cpu_time_ms if sampler else 0,
                peak_memory_mb=sampler.peak_memory_mb if sampler else 0.0,
                processes=sampler.max_processes if sampler else 0,
                syscalls_blocked=syscalls,
                monitors_unavailable=monitors(),
            )

        syscalls: list[str] = []
        try:
            input_disk = self._build_input_disk(req, workdir)
            console_log = workdir / "console.log"
            cmd = build_qemu_command(
                req,
                _ctx_for(workdir),
                profile,
                caps,
                img,
                cid,
                input_disk,
                console_log,
            )
            self._launched_command = list(cmd)
            self._image_dir = str(img)
            try:
                qemu_stderr = open(  # noqa: SIM115 -- fechado no finally
                    workdir / "qemu.stderr.log", "wb"
                )
                boot_started = time.monotonic()
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=qemu_stderr,
                    start_new_session=True,
                )
            except OSError as exc:
                raise InternalError(f"Não consegui iniciar o QEMU: {exc}") from exc
            finally:
                if qemu_stderr is not None:
                    qemu_stderr.close()
                    qemu_stderr = None

            try:
                agent = connect_agent(cid, cancel_event=req.cancel_event)
            except InternalError as exc:
                raise InternalError(
                    f"{exc.message}\nÚltimas linhas da consola do guest:\n"
                    f"{console_tail(console_log)}"
                ) from exc
            boot_ms = int((time.monotonic() - boot_started) * 1000)
            if agent is None:
                return boot_ms, raw_result(exit_code=None, cancelled=True), []

            try:
                prog_name = safe_member_name(req.binary.name)
                argv = [f"{SANDBOX_DIR}/{prog_name}", *req.args]
                inputs: list[tuple[str, bytes]] = []
                for f in req.input_files:
                    if not f.is_file():
                        raise InvalidRequestError(
                            f"Entrada não é um ficheiro regular: {f}"
                        )
                    inputs.append((safe_member_name(f.name), f.read_bytes()))
                program = None
                if input_disk is None:
                    program = req.binary.read_bytes()
                    if len(program) > 8 * 1024 * 1024:
                        raise InternalError(
                            "Programa > 8 MB: sem mtools, a entrega por vsock "
                            "está limitada a 8 MB (instala os pacotes 'mtools' "
                            "e 'dosfstools')."
                        )
                message = build_exec_message(
                    argv,
                    program=program,
                    inputs=inputs,
                    limits={
                        "timeout_s": timeout_s,
                        "memory_mb": req.memory_mb,
                        "max_processes": req.max_processes,
                        "cpu_percent": req.cpu_percent,
                    },
                )
            except ProtocolError as exc:
                raise InternalError(str(exc)) from exc
            except OSError as exc:
                raise InternalError(
                    f"Falha a ler programa/entradas da VM: {exc}"
                ) from exc

            cancelled = False
            try:
                agent.send(message, cancel_event=req.cancel_event)
            except _AgentCancelled:
                cancelled = True

            exit_code: int | None = None
            signal_number: int | None = None
            guest_timed_out = False
            host_timed_out = False
            fs_entries: list[dict] = []
            got_fs_diff = False
            agent_error: str | None = None
            transport_error: str | None = None

            if not cancelled:
                # The program's budget starts only after the complete request
                # reached the guest; boot and input-disk setup are excluded.
                exec_started = time.monotonic()
                deadline = exec_started + timeout_s + 5  # grace for result + diff
                fs_deadline: float | None = None
                with ResourceSampler(proc.pid) as active_sampler:
                    sampler = active_sampler
                    while True:
                        if _cancelled(req.cancel_event):
                            cancelled = True
                            break
                        now = time.monotonic()
                        if now >= deadline:
                            if exit_code is None:
                                host_timed_out = True
                            else:
                                transport_error = (
                                    "o resultado chegou sem o fs_diff final"
                                )
                            break
                        if fs_deadline is not None and now >= fs_deadline:
                            transport_error = "timeout à espera do fs_diff final"
                            break
                        wait = min(0.2, max(0.001, deadline - now))
                        if fs_deadline is not None:
                            wait = min(wait, max(0.001, fs_deadline - now))
                        msg = agent.recv(timeout_s=wait)
                        # Cancellation may arrive while recv is blocked; it
                        # takes precedence over a simultaneous EOF/result.
                        if _cancelled(req.cancel_event):
                            cancelled = True
                            break
                        if msg is None:
                            if agent.closed:
                                transport_error = agent.last_error or "agente desligado"
                                break
                            continue
                        event = msg.get("event")
                        if event in ("stdout", "stderr"):
                            try:
                                encoded = msg.get("data_b64", "")
                                if not isinstance(encoded, str):
                                    raise TypeError("data_b64 não é string")
                                chunk = base64.b64decode(encoded, validate=True)
                            except (ValueError, TypeError) as exc:
                                transport_error = (
                                    f"evento {event} com base64 inválido: {exc}"
                                )
                                break
                            capture.append(event, chunk)
                        elif event == "result":
                            value = msg.get("exit_code")
                            if type(value) is not int or exit_code is not None:
                                transport_error = "evento result inválido ou duplicado"
                                break
                            exit_code = value
                            sig = msg.get("signal")
                            signal_number = sig if type(sig) is int else None
                            guest_timed_out = msg.get("timed_out") is True
                            fs_deadline = time.monotonic() + 2.0
                        elif event == "fs_diff":
                            entries = msg.get("created", [])
                            if (
                                exit_code is None
                                or not isinstance(entries, list)
                                or len(entries) > 10000
                            ):
                                transport_error = "evento fs_diff inválido"
                                break
                            if not all(isinstance(entry, dict) for entry in entries):
                                transport_error = "entradas fs_diff inválidas"
                                break
                            fs_entries = list(entries)
                            got_fs_diff = True
                            break
                        elif event == "syscalls":
                            blocked = msg.get("blocked", [])
                            if isinstance(blocked, list):
                                syscalls = [str(s) for s in blocked]
                        elif event == "error":
                            agent_error = str(msg.get("message", "erro desconhecido"))
                            break

            if cancelled:
                return boot_ms, raw_result(exit_code=None, cancelled=True), []
            if agent_error is not None:
                raise InternalError(
                    f"O agente da microVM reportou um erro: {agent_error}\n"
                    f"Consola do guest:\n{console_tail(console_log)}"
                )
            if transport_error is not None:
                raise InternalError(
                    f"Protocolo/ligação do agente da microVM falhou: {transport_error}\n"
                    f"Consola do guest:\n{console_tail(console_log)}"
                )
            if not host_timed_out and (exit_code is None or not got_fs_diff):
                raise InternalError(
                    "O agente terminou sem resultado e fs_diff completos."
                )
            timed_out = guest_timed_out or host_timed_out
            raw = raw_result(
                exit_code=exit_code,
                signal_number=signal_number,
                timed_out=timed_out,
            )
            return boot_ms, raw, fs_entries
        finally:
            capture.close()
            if agent is not None:
                agent.close()
            if proc is not None:
                _kill(proc)
            release_guest_cid(cid_handle)

    def _build_input_disk(self, req: RunRequest, workdir: Path) -> Path | None:
        """Sized/read-only FAT input disk; every tool failure is explicit."""
        if shutil.which("mcopy") is None:
            return None  # documented base64/vsock fallback
        if shutil.which("mkfs.vfat") is None:
            raise InternalError(
                "Encontrei mcopy mas falta mkfs.vfat; instala 'dosfstools' "
                "ou remove 'mtools' para usar a entrega por vsock."
            )
        files = [req.binary, *req.input_files]
        names: set[str] = set()
        total = 0
        for file in files:
            if not file.is_file():
                raise InvalidRequestError(f"Não é um ficheiro regular: {file}")
            if file.name in names:
                raise InvalidRequestError(
                    f"Nomes duplicados no disco de entradas da VM: {file.name}"
                )
            names.add(file.name)
            try:
                total += file.stat().st_size
            except OSError as exc:
                raise InternalError(f"Não consegui medir {file}: {exc}") from exc

        mib = 1024 * 1024
        # Data + 25% for FAT/cluster slack + 1 MiB metadata, MiB aligned and
        # with the historical 8 MiB minimum. Reject impossible images clearly.
        needed = total + max(mib, total // 4) + mib
        size_bytes = max(8 * mib, ((needed + mib - 1) // mib) * mib)
        if size_bytes > 4095 * mib:
            raise InternalError(
                f"Entradas demasiado grandes para o disco VFAT da VM ({total} bytes)."
            )
        size_mb = size_bytes // mib
        disk = workdir / "inputs.vfat"
        try:
            with disk.open("wb") as fh:
                fh.truncate(size_bytes)
        except OSError as exc:
            raise InternalError(
                f"Não consegui criar {disk} ({size_mb} MiB): {exc}"
            ) from exc

        def run_tool(argv: list[str], timeout: int) -> subprocess.CompletedProcess:
            try:
                return subprocess.run(
                    argv, capture_output=True, timeout=timeout, check=False
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise InternalError(
                    f"Falha a executar {argv[0]} para o disco VFAT: {exc}"
                ) from exc

        mkfs = run_tool(["mkfs.vfat", str(disk)], 30)
        if mkfs.returncode != 0:
            detail = (mkfs.stderr + mkfs.stdout).decode("utf-8", errors="replace")[:500]
            raise InternalError(
                f"mkfs.vfat falhou para o disco de {size_mb} MiB "
                f"(entradas={total} bytes): {detail}"
            )
        mcopy = run_tool(
            ["mcopy", "-i", str(disk), "-n", *[str(f) for f in files], "::/"], 60
        )
        if mcopy.returncode != 0:
            detail = (mcopy.stderr + mcopy.stdout).decode("utf-8", errors="replace")[
                :500
            ]
            raise InternalError(
                "Falha a criar o disco de entradas da VM (mcopy; "
                f"disco={size_mb} MiB, entradas={total} bytes): {detail}"
            )
        return disk


def _kill(proc: subprocess.Popen) -> None:
    """Kill the QEMU session if needed and ALWAYS reap it with wait()."""
    try:
        if proc.poll() is None:
            try:
                if hasattr(os, "killpg"):
                    os.killpg(proc.pid, signal.SIGKILL)
                else:
                    proc.kill()
            except (OSError, ProcessLookupError):
                try:
                    proc.kill()
                except OSError:
                    pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                pass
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
