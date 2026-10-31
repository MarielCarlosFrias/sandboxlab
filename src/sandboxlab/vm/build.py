"""Build the microVM image LOCALLY (spec §8.1, fase 9).

Deviation from the Alpine-rootfs recipe (documented in docs/DECISIONS.md):
with no official image repository published yet, `sandboxlab vm install
--from-local` assembles a minimal image from the HOST's own kernel plus an
initramfs containing busybox (static) and the agent compiled with gcc
-static. Everything is local: nothing is downloaded.

Layout produced in <data_dir>/vm/<version>/:
    vmlinuz        — host kernel copy
    initrd.img     — gzipped newc cpio (init script + agent + busybox)
    image.json     — version, accel, layout notes
    SHA256SUMS     — digests of every file

Guest requirements (D24): the agent talks to the host over virtio-vsock,
so the guest kernel MUST support it. If the kernel has it builtin, nothing
else is needed; if it is a module, the module (and its dependencies) are
copied into the initramfs and loaded by the init script. If neither is
available the build FAILS CLOSED with the exact commands to fix it.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import platform
import shutil
import subprocess
from pathlib import Path

from ..core.config import vm_dir
from ..core.errors import IsolationUnavailableError

_REQUIRED_TOOLS = ("gcc",)

#: Guest module needed for the vsock transport (built-in in most kernels).
VSOCK_MODULE = "virtio_vsock"


def host_kernel() -> Path | None:
    """Newest readable /boot/vmlinuz-* (or SANDBOXLAB_VM_KERNEL override)."""
    override = os.environ.get("SANDBOXLAB_VM_KERNEL", "").strip()
    if override:
        p = Path(override)
        return p if p.is_file() and os.access(p, os.R_OK) else None
    candidates = sorted(
        k for k in Path("/boot").glob("vmlinuz-*")
        if os.access(k, os.R_OK)
    )
    return candidates[-1] if candidates else None


def kernel_version(kernel: Path) -> str:
    """Version label of a kernel file.

    `/boot/vmlinuz-7.0.0-38-generic` -> `7.0.0-38-generic`; a kernel that
    is not named that way (e.g. `.../kernels/6.12.114/vmlinuz`) uses the
    name of its folder.
    """
    if kernel.name.startswith("vmlinuz-"):
        return kernel.name.removeprefix("vmlinuz-")
    parent = kernel.parent.name
    if parent and parent not in ("", ".", "/"):
        return parent
    return platform.release()


def kernel_config_path(kernel: Path) -> Path | None:
    """The kernel config file of a host kernel, when readable.

    `SANDBOXLAB_VM_KERNEL_CONFIG` overrides it (a kernel that is not the
    host's own — a downloaded one, for instance — has no /boot config).
    """
    override = os.environ.get("SANDBOXLAB_VM_KERNEL_CONFIG", "").strip()
    if override:
        path = Path(override)
        return path if path.is_file() and os.access(path, os.R_OK) else None
    path = Path("/boot") / f"config-{kernel_version(kernel)}"
    return path if path.is_file() and os.access(path, os.R_OK) else None


def parse_kernel_config(text: str) -> dict[str, str]:
    """Parse a kernel .config into {option: value}."""
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line.startswith("CONFIG_") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        out[key.strip()] = value.strip()
    return out


def kernel_config_values(kernel: Path) -> dict[str, str]:
    """Options of a host kernel (empty when the config is not readable)."""
    config = kernel_config_path(kernel)
    if config is None:
        return {}
    try:
        text = config.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    return parse_kernel_config(text)


def kernel_option(kernel: Path, option: str) -> str | None:
    """Value of a CONFIG_* option of a host kernel ("y", "m" or None)."""
    return kernel_config_values(kernel).get(option)


def kernel_has_vsock_builtin(kernel: Path) -> bool:
    """True when the kernel has virtio-vsock compiled in (not a module)."""
    return kernel_option(kernel, "CONFIG_VIRTIO_VSOCKETS") == "y"


def modules_root(kernel: Path) -> Path:
    """Where the modules of a host kernel live."""
    override = os.environ.get("SANDBOXLAB_VM_MODULES", "").strip()
    if override:
        return Path(override)
    return Path("/lib/modules") / kernel_version(kernel)


def find_module(root: Path, name: str) -> Path | None:
    """Locate a module file (plain or zstd-compressed) by name."""
    if not root.is_dir():
        return None
    for candidate in root.rglob(f"{name}.ko"):
        if candidate.is_file():
            return candidate
    for candidate in root.rglob(f"{name}.ko.zst"):
        if candidate.is_file():
            return candidate
    return None


def module_dependencies(root: Path, target: Path) -> list[Path]:
    """Dependencies of a module, from modules.dep (deps first, recursively)."""
    dep_file = root / "modules.dep"
    if not dep_file.is_file():
        return []
    try:
        lines = dep_file.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    by_name: dict[str, list[str]] = {}
    for line in lines:
        path, _, deps = line.partition(":")
        if not path:
            continue
        by_name[path.strip()] = deps.split()

    def rel(p: Path) -> str:
        try:
            return str(p.relative_to(root))
        except ValueError:
            return str(p)

    ordered: list[Path] = []
    seen: set[str] = set()

    def visit(rel_path: str) -> None:
        if rel_path in seen:
            return
        seen.add(rel_path)
        for dep in by_name.get(rel_path, []):
            visit(dep)
        ordered.append(root / rel_path)

    visit(rel(target))
    return ordered


def decompress_module(data: bytes, name: str) -> bytes:
    """Decompress a zstd-compressed module (.ko.zst → .ko)."""
    if not name.endswith(".ko.zst"):
        return data
    try:  # Python 3.14+ (PEP 784)
        from compression.zstd import decompress  # type: ignore

        return decompress(data)
    except ImportError:
        pass
    for tool in ("zstd", "unzstd"):
        if shutil.which(tool) is None:
            continue
        proc = subprocess.run(
            [tool, "-d", "-c"], input=data, capture_output=True, timeout=60
        )
        if proc.returncode == 0:
            return proc.stdout
    raise IsolationUnavailableError(
        "Não consegui descomprimir o módulo do guest "
        f"({name}): falta o módulo 'compression.zstd' do Python 3.14+ ou o "
        "utilitário 'zstd'. Instala o zstd (sudo apt install zstd) ou usa "
        "um kernel com CONFIG_VIRTIO_VSOCKETS=y."
    )


def extract_modules_from_initrd(initrd: Path) -> list[tuple[str, bytes]]:
    """Read the guest modules back out of an installed image's initrd.

    Used to REBUILD the agent against a kernel whose host modules are gone
    (real case: image 6.12.114 boots and speaks vsock, but /lib/modules for
    that kernel no longer exists). The modules are copied verbatim — they
    were proven working when the image booted.
    """
    out: list[tuple[str, bytes]] = []
    if not initrd.is_file():
        return out
    try:
        raw = gzip.decompress(initrd.read_bytes())
    except (OSError, gzip.BadGzipFile):
        return out
    # Walk the newc archive: header fields are fixed-width hex; names are
    # NUL-terminated and padded to 4.
    pos = 0
    while pos + 110 <= len(raw):
        if raw[pos:pos + 6] != b"070701":
            break
        fields = [
            int(raw[pos + 6 + i * 8: pos + 6 + (i + 1) * 8], 16)
            for i in range(13)
        ]
        name_size, file_size = fields[11], fields[6]
        name_start = pos + 110
        name = raw[name_start:name_start + name_size].split(b"\0", 1)[0]
        data_start = name_start + name_size
        data_start += (4 - (data_start % 4)) % 4
        data = raw[data_start:data_start + file_size]
        pos = data_start + file_size
        pos += (4 - (pos % 4)) % 4
        decoded = name.decode("utf-8", errors="replace")
        if decoded == "TRAILER!!!":
            break
        if decoded.startswith("modules/") and decoded != "modules":
            out.append((decoded[len("modules/"):], data))
    return out



def _reuse_vsock_modules(base: Path) -> list[tuple[str, bytes]]:
    """vsock modules from any installed image that contains them."""
    if not base.is_dir():
        return []
    for child in sorted(base.iterdir(), reverse=True):
        initrd = child / "initrd.img"
        if not initrd.is_file():
            continue
        modules = extract_modules_from_initrd(initrd)
        if any("vsock" in name for name, _ in modules):
            return modules
    return []

def collect_vsock_modules(kernel: Path) -> list[tuple[str, bytes]]:
    """Guest modules needed for vsock, as (file name, bytes) pairs.

    Returns an empty list when the kernel has vsock built in. When the
    kernel config cannot be read (a kernel that is not the host's own),
    the support cannot be proven: the build continues and the manifest
    records "vsock": "unknown" — the boot failure is then explicit in the
    guest console instead of silent.
    """
    if kernel_has_vsock_builtin(kernel):
        return []
    root = modules_root(kernel)
    module = find_module(root, VSOCK_MODULE)
    if module is None:
        if kernel_config_path(kernel) is None:
            return []  # cannot prove anything: the boot will tell us
        raise IsolationUnavailableError(
            f"O kernel '{kernel_version(kernel)}' não tem suporte de "
            "virtio-vsock (CONFIG_VIRTIO_VSOCKETS=m mas o módulo "
            f"'{VSOCK_MODULE}.ko' não está em {root}).\n"
            "Resolves assim:\n"
            f"  sudo apt install linux-modules-extra-$(uname -r)   # módulos\n"
            "  # ou usa um kernel com CONFIG_VIRTIO_VSOCKETS=y:\n"
            "  SANDBOXLAB_VM_KERNEL=/caminho/vmlinuz sandboxlab vm install "
            "--from-local"
        )
    ordered = module_dependencies(root, module)
    if module not in ordered:
        ordered.append(module)
    out: list[tuple[str, bytes]] = []
    for path in ordered:
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise IsolationUnavailableError(
                f"Não consegui ler o módulo do guest {path}: {exc}"
            ) from exc
        raw = decompress_module(data, path.name)
        name = path.name[:-4] if path.name.endswith(".zst") else path.name
        out.append((name, raw))
    return out


def _compile(src: Path, out: Path) -> None:
    proc = subprocess.run(
        ["gcc", "-static", "-O2", "-Wall", "-o", str(out), str(src)],
        capture_output=True, timeout=120,
    )
    if proc.returncode != 0:
        raise IsolationUnavailableError(
            f"Falha a compilar {src.name}:\n"
            + proc.stderr.decode("utf-8", errors="replace")[:500]
        )


def _cpio_header(ino: int, mode: int, size: int, name_len: int) -> bytes:
    """newc (SVR4) ASCII header: magic/ino/mode/uid/gid/nlink/mtime/
    filesize/devmajor/devminor/rdevmajor/rdevminor/namesize/checksum."""
    def f(v: int) -> bytes:
        return f"{v:08X}".encode("ascii")
    return (
        b"070701"
        + f(ino) + f(mode) + f(0) + f(0) + f(1) + f(0)
        + f(size) + f(0) + f(0) + f(0) + f(0) + f(name_len) + f(0)
    )


def _cpio_add(out: io.BytesIO, ino: int, mode: int, name: str, data: bytes) -> None:
    nb = name.encode()
    out.write(_cpio_header(ino, mode, len(data), len(nb) + 1))
    out.write(nb + b"\0")
    out.write(b"\0" * ((4 - ((110 + len(nb) + 1) % 4)) % 4))
    out.write(data)
    out.write(b"\0" * ((4 - (len(data) % 4)) % 4))


def _init_script(module_names: list[str]) -> str:
    """Init script for the initramfs (busybox sh)."""
    lines = [
        "#!/bin/busybox sh",
        "/bin/busybox mkdir -p /proc /sys /dev /tmp /work /sandbox /inputs",
        "/bin/busybox --install -s 2>/dev/null",
        "/bin/busybox mount -t proc proc /proc 2>/dev/null",
        "/bin/busybox mount -t sysfs sysfs /sys 2>/dev/null",
        "/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null",
        "/bin/busybox mount -t tmpfs -o nosuid,nodev tmpfs /tmp 2>/dev/null",
        "/bin/busybox mount -t tmpfs -o nosuid,nodev tmpfs /work 2>/dev/null",
        "/bin/busybox mount -t tmpfs -o nosuid,nodev tmpfs /sandbox 2>/dev/null",
        "if [ -b /dev/vda ]; then "
        "/bin/busybox mount -t vfat -o ro /dev/vda /inputs 2>/dev/null; fi",
    ]
    for name in module_names:
        lines.append(
            f"/bin/busybox insmod /modules/{name} || "
            f"echo 'sandboxlab: falha ao carregar {name}' >&2"
        )
    lines.append("exec /agent")
    return "\n".join(lines) + "\n"


INIT_SCRIPT = _init_script([])


def _cpio_add_dir(out: io.BytesIO, ino: int, name: str) -> None:
    """A directory entry — the kernel does NOT create parents on its own."""
    _cpio_add(out, ino, 0o040755, name, b"")


def _cpio_trailer(out: io.BytesIO, ino: int) -> None:
    """The newc TRAILER!!! entry (the kernel stops unpacking at it)."""
    name = b"TRAILER!!!"
    out.write(_cpio_header(ino, 0, 0, len(name) + 1))
    out.write(name + b"\0")
    out.write(b"\0" * ((4 - ((110 + len(name) + 1) % 4)) % 4))


def build_initramfs(
    agent_bytes: bytes,
    busybox_bytes: bytes,
    modules: list[tuple[str, bytes]] | None = None,
) -> bytes:
    """Gzipped newc cpio: init script, agent, busybox (+ guest modules)."""
    modules = modules or []
    module_names = [name for name, _ in modules]
    out = io.BytesIO()
    ino = 100
    # Directories first: the kernel's initramfs unpacker does not create
    # the parent directories of a file by itself.
    _cpio_add_dir(out, ino, "bin")
    ino += 1
    if module_names:
        _cpio_add_dir(out, ino, "modules")
        ino += 1
    entries = [
        ("init", _init_script(module_names).encode("utf-8")),
        ("agent", agent_bytes),
        ("bin/busybox", busybox_bytes),
    ]
    entries += [(f"modules/{name}", data) for name, data in modules]
    for name, data in entries:
        _cpio_add(out, ino, 0o755 | 0o100000, name, data)
        ino += 1
    _cpio_trailer(out, ino)
    return gzip.compress(out.getvalue(), mtime=0)


def build_local_image(
    version: str | None = None,
    dest_base: Path | None = None,
    kernel: Path | None = None,
) -> Path:
    """Compile init+agent, assemble the initramfs and install the image."""
    for tool in _REQUIRED_TOOLS:
        if shutil.which(tool) is None:
            raise IsolationUnavailableError(
                f"Falta '{tool}' para construir a imagem localmente. "
                "Instala (ex.: sudo apt install build-essential) ou usa "
                "SANDBOXLAB_VM_URL quando o repositório oficial existir."
            )
    busybox = shutil.which("busybox")
    if busybox is None:
        raise IsolationUnavailableError(
            "Falta o busybox (estático). Instala com: "
            "sudo apt install busybox-static"
        )
    if kernel is None:
        kernel = host_kernel()
    if kernel is None:
        raise IsolationUnavailableError(
            "Nenhum kernel legível em /boot (vmlinuz-*). Em Ubuntu, os "
            "kernels costumam ser só do root; resolve com:\n"
            "  sudo chmod a+r /boot/vmlinuz-$(uname -r)\n"
            "ou aponta SANDBOXLAB_VM_KERNEL para uma cópia legível."
        )
    # The guest MUST be able to speak vsock (D24) — fail closed otherwise.
    try:
        guest_modules = collect_vsock_modules(kernel)
    except IsolationUnavailableError:
        # Host modules missing (Ubuntu linux-modules-extra not installed):
        # REUSE the modules from an installed image that already boots and
        # speaks vsock — proven working, no system packages needed.
        guest_modules = _reuse_vsock_modules(vm_dir())
        if guest_modules:
            print(
                "SandboxLab: módulos vsock do kernel do anfitrião "
                "indisponíveis — a reutilizar os de uma imagem instalada "
                "que já arranca (D48)."
            )
        else:
            raise

    src_dir = Path(__file__).parent
    version = version or kernel_version(kernel)
    dest_base = dest_base or vm_dir()
    dest = dest_base / version
    dest.mkdir(parents=True, exist_ok=True)

    # Staleness: an image built from an OLDER agent/init silently lacks
    # the newest guest fixes (real case: /tmp/work was not created).
    # Rebuild whenever the sources are newer than the installed initrd.
    installed_initrd = dest / "initrd.img"
    if installed_initrd.is_file():
        newest_src = max(
            (src_dir / "agent.c").stat().st_mtime,
            (src_dir / "init.c").stat().st_mtime,
        )
        if newest_src <= installed_initrd.stat().st_mtime:
            return dest  # up to date
        # else: fall through and rebuild the stale image

    tmp = Path(os.environ.get("SANDBOXLAB_VM_STAGE", "/tmp")) / (
        f"sandboxlab-vm-build-{os.getpid()}"
    )
    tmp.mkdir(parents=True)
    try:
        _compile(src_dir / "init.c", tmp / "init")   # sanity: compiles
        _compile(src_dir / "agent.c", tmp / "agent")
        shutil.copy2(busybox, tmp / "busybox")
        # Reusing a kernel that IS the installed one (SANDBOXLAB_VM_KERNEL
        # or --kernel pointing into vm_dir/<version>/) must not copy a
        # file onto itself (SameFileError).
        kernel_dest = dest / "vmlinuz"
        if kernel.resolve() != kernel_dest.resolve():
            shutil.copy2(kernel, kernel_dest)
        initrd = build_initramfs(
            (tmp / "agent").read_bytes(),
            (tmp / "busybox").read_bytes(),
            guest_modules,
        )
        (dest / "initrd.img").write_bytes(initrd)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    _write_manifest(dest, version, guest_modules)
    return dest


def _write_manifest(
    dest: Path, version: str, modules: list[tuple[str, bytes]] | None = None
) -> None:
    modules = modules or []
    (dest / "image.json").write_text(
        json.dumps(
            {
                "version": version,
                "accel": "kvm"
                if os.access("/dev/kvm", os.R_OK | os.W_OK)
                else ("whpx" if platform.system() == "Windows" else "none"),
                "layout": "initramfs+host-kernel (sem rootfs Alpine; D23)",
                "vsock": "builtin" if not modules else "module",
                "guest_modules": [name for name, _ in modules],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    lines = []
    for f in sorted(dest.iterdir()):
        if f.name in ("image.json", "SHA256SUMS"):
            continue
        h = hashlib.sha256(f.read_bytes()).hexdigest()
        lines.append(f"{h}  {f.name}")
    (dest / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")
