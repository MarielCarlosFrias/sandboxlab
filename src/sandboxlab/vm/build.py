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
import hmac
import io
import json
import os
import platform
import re
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path, PurePosixPath

from .. import __version__
from ..core.config import vm_dir
from ..core.errors import IsolationUnavailableError

_REQUIRED_TOOLS = ("gcc",)

#: Guest module needed for the vsock transport (built-in in most kernels).
VSOCK_MODULE = "virtio_vsock"
_VSOCK_STATUSES = frozenset(("builtin", "module", "unknown"))
_NINEP_STATUSES = frozenset(("builtin", "unavailable", "unknown"))
_NINEP_OPTIONS = ("CONFIG_NET_9P", "CONFIG_NET_9P_VIRTIO", "CONFIG_9P_FS")
_MODULE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*\.ko\Z")
MANIFEST_NAME = "image.json"
SBOM_NAME = "sbom.json"
SUMS_NAME = "SHA256SUMS"
IMAGE_FILES = ("vmlinuz", "initrd.img", MANIFEST_NAME, SBOM_NAME)
SOURCE_DATE_EPOCH = 0


def canonical_json_bytes(data: dict) -> bytes:
    """Canonical JSON: sorted keys, compact separators, UTF-8 and final LF."""
    return (
        json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        + "\n"
    ).encode("utf-8")


def _write_canonical_json(path: Path, data: dict) -> None:
    path.write_bytes(canonical_json_bytes(data))
    path.chmod(0o644)
    os.utime(path, (SOURCE_DATE_EPOCH, SOURCE_DATE_EPOCH))


def _validate_version(version: str) -> str:
    """A version is one path component, never a destination traversal."""
    if (
        not version
        or version in (".", "..")
        or "/" in version
        or "\\" in version
        or "\x00" in version
    ):
        raise IsolationUnavailableError(
            f"Versão de imagem inválida ou insegura: {version!r}."
        )
    return version


def _validate_module_name(name: str) -> str:
    """Modules are flat, harmless file names below the guest /modules dir."""
    if not isinstance(name, str) or _MODULE_NAME.fullmatch(name) is None:
        raise IsolationUnavailableError(
            f"Nome de módulo do guest inválido ou inseguro: {name!r}."
        )
    return name


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def host_kernel() -> Path | None:
    """Newest readable /boot/vmlinuz-* (or SANDBOXLAB_VM_KERNEL override)."""
    override = os.environ.get("SANDBOXLAB_VM_KERNEL", "").strip()
    if override:
        p = Path(override)
        return p if p.is_file() and os.access(p, os.R_OK) else None
    candidates = sorted(
        k for k in Path("/boot").glob("vmlinuz-*") if os.access(k, os.R_OK)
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
    if kernel.name == "bzImage" and len(kernel.parents) > 3:
        release_file = kernel.parents[3] / "include" / "config" / "kernel.release"
        if release_file.is_file():
            return _validate_version(release_file.read_text(encoding="utf-8").strip())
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
    # Downloaded/custom kernels commonly keep their config next to vmlinuz.
    # Accept that layout before falling back to the host's /boot convention.
    candidates = (
        kernel.parent / "config",
        kernel.parent / ".config",
        kernel.parent / f"config-{kernel_version(kernel)}",
        Path("/boot") / f"config-{kernel_version(kernel)}",
    )
    for path in candidates:
        if path.is_file() and os.access(path, os.R_OK):
            return path
    return None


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


def kernel_9p_status(kernel: Path) -> str:
    """Declare only the built-in 9p layout supported by this initramfs.

    Missing 9p is optional: the backend retains its explicit VFAT/vsock
    fallback. A partial or modular configuration is not optimistically called
    builtin because this builder does not pack the corresponding 9p modules.
    """
    values = kernel_config_values(kernel)
    options = [values.get(name) for name in _NINEP_OPTIONS]
    if all(value == "y" for value in options):
        return "builtin"
    if any(value is not None for value in options):
        return "unavailable"
    return "unknown"


def modules_root(kernel: Path) -> Path:
    """Where the modules of a host kernel live."""
    override = os.environ.get("SANDBOXLAB_VM_MODULES", "").strip()
    if override:
        return Path(override)
    return Path("/lib/modules") / kernel_version(kernel)


def find_module(root: Path, name: str) -> Path | None:
    """Locate a module without following a symlink outside modules root."""
    if not root.is_dir():
        return None
    resolved_root = root.resolve()
    for pattern in (f"{name}.ko", f"{name}.ko.zst"):
        for candidate in root.rglob(pattern):
            try:
                resolved = candidate.resolve(strict=True)
                resolved.relative_to(resolved_root)
            except (OSError, ValueError):
                continue
            if resolved.is_file():
                return resolved
    return None


def module_dependencies(root: Path, target: Path) -> list[Path]:
    """Dependencies of a module, from modules.dep (deps first, recursively).

    Every path in modules.dep must stay below root. A malformed dependency
    list is an error, not a reason to read an arbitrary host file.
    """
    dep_file = root / "modules.dep"
    if not dep_file.is_file():
        return []
    try:
        lines = dep_file.read_text(encoding="utf-8", errors="replace").splitlines()
        target_rel = (
            target.resolve(strict=True)
            .relative_to(root.resolve(strict=True))
            .as_posix()
        )
    except (OSError, ValueError) as exc:
        raise IsolationUnavailableError(
            f"Não consegui validar as dependências do módulo {target}: {exc}"
        ) from exc

    def safe_rel(value: str) -> str:
        path = PurePosixPath(value)
        if (
            not value
            or "\\" in value
            or path.is_absolute()
            or not path.parts
            or ".." in path.parts
        ):
            raise IsolationUnavailableError(
                f"Caminho inseguro em {dep_file}: {value!r}."
            )
        return path.as_posix()

    by_name: dict[str, list[str]] = {}
    for line in lines:
        path, separator, deps = line.partition(":")
        if not separator or not path.strip():
            continue
        by_name[safe_rel(path.strip())] = [safe_rel(dep) for dep in deps.split()]

    ordered: list[Path] = []
    seen: set[str] = set()

    def visit(rel_path: str) -> None:
        if rel_path in seen:
            return
        seen.add(rel_path)
        for dep in by_name.get(rel_path, []):
            visit(dep)
        candidate = (root / rel_path).resolve()
        try:
            candidate.relative_to(root.resolve())
        except ValueError as exc:
            raise IsolationUnavailableError(
                f"Dependência fora de {root}: {rel_path!r}."
            ) from exc
        ordered.append(candidate)

    visit(safe_rel(target_rel))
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
    failures: list[str] = []
    for tool in ("zstd", "unzstd"):
        if shutil.which(tool) is None:
            continue
        try:
            proc = subprocess.run(
                [tool, "-d", "-c"],
                input=data,
                capture_output=True,
                timeout=60,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            failures.append(f"{tool}: {exc}")
            continue
        if proc.returncode == 0:
            return proc.stdout
        failures.append(f"{tool}: exit {proc.returncode}")
    if failures:
        raise IsolationUnavailableError(
            f"Falha a descomprimir o módulo do guest {name}: " + "; ".join(failures)
        )
    raise IsolationUnavailableError(
        "Não consegui descomprimir o módulo do guest "
        f"({name}): falta o módulo 'compression.zstd' do Python 3.14+ ou o "
        "utilitário 'zstd'. Instala o zstd (sudo apt install zstd) ou usa "
        "um kernel com CONFIG_VIRTIO_VSOCKETS=y."
    )


def extract_modules_from_initrd(initrd: Path) -> list[tuple[str, bytes]]:
    """Extract safe module names and bytes from a newc initramfs.

    Compatibility is NOT inferred here: callers must separately verify the
    donor kernel, artefact digests and every module's vermagic.
    """
    out: list[tuple[str, bytes]] = []
    if not initrd.is_file():
        return out
    try:
        raw = gzip.decompress(initrd.read_bytes())
    except (OSError, gzip.BadGzipFile):
        return out

    def malformed(detail: str) -> IsolationUnavailableError:
        return IsolationUnavailableError(f"Initramfs inválido em {initrd}: {detail}.")

    # Walk the newc archive: header fields are fixed-width hex; names are
    # NUL-terminated and padded to 4.
    pos = 0
    trailer = False
    while pos + 110 <= len(raw):
        if raw[pos : pos + 6] != b"070701":
            raise malformed("cabeçalho newc em falta")
        try:
            fields = [
                int(raw[pos + 6 + i * 8 : pos + 6 + (i + 1) * 8], 16) for i in range(13)
            ]
        except ValueError as exc:
            raise malformed("cabeçalho newc não hexadecimal") from exc
        name_size, file_size = fields[11], fields[6]
        name_start = pos + 110
        name_end = name_start + name_size
        if name_size < 1 or name_end > len(raw):
            raise malformed("nome de entrada truncado")
        name = raw[name_start:name_end]
        if not name.endswith(b"\0") or b"\0" in name[:-1]:
            raise malformed("nome de entrada sem terminação válida")
        data_start = name_end + ((4 - (name_end % 4)) % 4)
        data_end = data_start + file_size
        if data_end > len(raw):
            raise malformed("conteúdo de entrada truncado")
        data = raw[data_start:data_end]
        pos = data_end + ((4 - (data_end % 4)) % 4)
        try:
            decoded = name[:-1].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise malformed("nome de entrada não é UTF-8") from exc
        if decoded == "TRAILER!!!":
            trailer = True
            break
        if decoded.startswith("modules/"):
            module_name = decoded[len("modules/") :]
            _validate_module_name(module_name)
            out.append((module_name, data))
    if not trailer:
        raise malformed("TRAILER!!! em falta")
    return out


def _module_vermagic(path: Path) -> str:
    """Read vermagic with kmod, turning command failures into build errors."""
    tool = shutil.which("modinfo")
    if tool is None:
        raise IsolationUnavailableError(
            "Falta 'modinfo' para provar a compatibilidade dos módulos "
            "vsock (vermagic). Instala kmod (ex.: sudo apt install kmod)."
        )
    try:
        proc = subprocess.run(
            [tool, "-F", "vermagic", str(path)],
            capture_output=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise IsolationUnavailableError(
            f"Falha a executar modinfo para {path.name}: {exc}"
        ) from exc
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()[:500]
        raise IsolationUnavailableError(
            f"modinfo rejeitou o módulo {path.name}: "
            f"{detail or f'exit {proc.returncode}'}."
        )
    vermagic = proc.stdout.decode("utf-8", errors="replace").strip()
    if not vermagic or "\n" in vermagic:
        raise IsolationUnavailableError(
            f"modinfo devolveu vermagic inválido para {path.name}."
        )
    return vermagic


def _validate_vsock_modules(modules: list[tuple[str, bytes]], release: str) -> None:
    """Require valid ELF modules of exactly the kernel being built."""
    names = [name for name, _ in modules]
    if f"{VSOCK_MODULE}.ko" not in names:
        raise IsolationUnavailableError(
            f"O conjunto não contém o módulo obrigatório {VSOCK_MODULE}.ko."
        )
    if len(names) != len(set(names)):
        raise IsolationUnavailableError("Há módulos duplicados no initramfs.")
    with tempfile.TemporaryDirectory(prefix="sandboxlab-vsock-verify-") as tmp:
        for name, data in modules:
            _validate_module_name(name)
            if not data.startswith(b"\x7fELF"):
                raise IsolationUnavailableError(
                    f"O módulo {name} não é um objeto ELF válido."
                )
            path = Path(tmp) / name
            path.write_bytes(data)
            vermagic = _module_vermagic(path)
            module_release = vermagic.split(None, 1)[0]
            if module_release != release:
                raise IsolationUnavailableError(
                    f"Módulo {name} incompatível: vermagic é do kernel "
                    f"'{module_release}', mas a imagem é '{release}'."
                )


def _read_image_manifest(image: Path, release: str) -> dict:
    if image.is_symlink() or not image.is_dir():
        raise IsolationUnavailableError("Imagem de outro kernel ou insegura.")
    try:
        data = json.loads((image / "image.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise IsolationUnavailableError(
            f"Manifesto inválido na imagem {image}: {exc}"
        ) from exc
    names = data.get("guest_modules")
    status = data.get("vsock")
    if (
        data.get("version") != release
        or status not in _VSOCK_STATUSES
        or not isinstance(names, list)
        or any(not isinstance(name, str) for name in names)
    ):
        raise IsolationUnavailableError(
            f"Manifesto sem proveniência vsock válida em {image}."
        )
    if (
        (status == "builtin" and names)
        or (status == "module" and not names)
        or (status == "unknown" and names)
    ):
        raise IsolationUnavailableError(f"Manifesto vsock incoerente em {image}.")
    return data


def _verify_image_sums(image: Path) -> None:
    """Require exactly the local image files and validate every SHA-256."""
    sums = image / SUMS_NAME
    if image.is_symlink() or not image.is_dir() or sums.is_symlink():
        raise IsolationUnavailableError(f"Imagem ausente ou insegura: {image}.")
    try:
        raw = sums.read_bytes()
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise IsolationUnavailableError(f"Não consegui ler {sums}: {exc}") from exc
    if not text.endswith("\n") or "\r" in text:
        raise IsolationUnavailableError(f"{sums} não está no formato canónico.")
    entries: dict[str, str] = {}
    for line in text.splitlines():
        digest, separator, name = line.partition("  ")
        if (
            not separator
            or re.fullmatch(r"[0-9a-f]{64}", digest) is None
            or name not in IMAGE_FILES
            or name in entries
        ):
            raise IsolationUnavailableError(
                f"Linha inválida ou insegura em {sums}: {line!r}."
            )
        entries[name] = digest
    if set(entries) != set(IMAGE_FILES):
        raise IsolationUnavailableError(
            f"{sums} tem de conter exactamente {', '.join(IMAGE_FILES)}."
        )
    canonical = "".join(f"{entries[name]}  {name}\n" for name in sorted(entries))
    if text != canonical:
        raise IsolationUnavailableError(f"{sums} não está ordenado/canónico.")
    for name, expected in entries.items():
        artefact = image / name
        if artefact.is_symlink() or not artefact.is_file():
            raise IsolationUnavailableError(
                f"Artefacto ausente ou inseguro: {artefact}."
            )
        if not hmac.compare_digest(_sha256_file(artefact), expected):
            raise IsolationUnavailableError(
                f"SHA-256 não corresponde ao artefacto {artefact}."
            )


def verify_image_integrity(image: Path) -> dict:
    """Validate hashes, canonical JSON and the manifest/SBOM hash linkage."""
    image = Path(image)
    _verify_image_sums(image)
    try:
        manifest_bytes = (image / MANIFEST_NAME).read_bytes()
        sbom_bytes = (image / SBOM_NAME).read_bytes()
        manifest = json.loads(manifest_bytes)
        sbom = json.loads(sbom_bytes)
    except (OSError, ValueError) as exc:
        raise IsolationUnavailableError(
            f"Manifesto/SBOM inválido na imagem {image}: {exc}"
        ) from exc
    if (
        not isinstance(manifest, dict)
        or not isinstance(sbom, dict)
        or manifest_bytes != canonical_json_bytes(manifest)
        or sbom_bytes != canonical_json_bytes(sbom)
    ):
        raise IsolationUnavailableError("Manifesto e SBOM têm de ser JSON canónico.")
    version = manifest.get("version")
    _validate_version(version if isinstance(version, str) else "")
    if manifest.get("schema_version") != 1 or sbom.get("bomFormat") != "CycloneDX":
        raise IsolationUnavailableError("Versão de manifesto/SBOM não suportada.")
    _read_image_manifest(image, version)
    artefacts = manifest.get("artifacts")
    if not isinstance(artefacts, dict):
        raise IsolationUnavailableError("Manifesto sem hashes dos artefactos.")
    for name in ("vmlinuz", "initrd.img"):
        record = artefacts.get(name)
        path = image / name
        if (
            not isinstance(record, dict)
            or record.get("sha256") != _sha256_file(path)
            or record.get("size") != path.stat().st_size
        ):
            raise IsolationUnavailableError(
                f"Manifesto não corresponde ao artefacto {name}."
            )
    components = sbom.get("components")
    if not isinstance(components, list):
        raise IsolationUnavailableError("SBOM sem componentes.")
    by_name = {
        component.get("name"): component
        for component in components
        if isinstance(component, dict)
    }
    for name, artefact in (("linux-kernel", "vmlinuz"), ("initramfs", "initrd.img")):
        component = by_name.get(name, {})
        hashes = component.get("hashes", [])
        expected = artefacts[artefact]["sha256"]
        if not any(
            isinstance(item, dict)
            and item.get("alg") == "SHA-256"
            and item.get("content") == expected
            for item in hashes
        ):
            raise IsolationUnavailableError(f"SBOM não cobre {artefact}.")
    return manifest


def _verified_image_modules(image: Path, kernel: Path) -> list[tuple[str, bytes]]:
    """Modules reusable only from the exact, integrity-checked kernel."""
    release = kernel_version(kernel)
    if image.name != release:
        raise IsolationUnavailableError("Imagem de outro kernel.")
    manifest = _read_image_manifest(image, release)
    if manifest["vsock"] != "module":
        raise IsolationUnavailableError(
            f"A imagem {image} não declara suporte vsock modular."
        )
    _verify_image_sums(image)
    if _sha256_file(kernel) != _sha256_file(image / "vmlinuz"):
        raise IsolationUnavailableError(
            f"O kernel {kernel} não é idêntico ao de {image}."
        )
    modules = extract_modules_from_initrd(image / "initrd.img")
    if [name for name, _ in modules] != manifest["guest_modules"]:
        raise IsolationUnavailableError(
            f"Os módulos extraídos não correspondem ao manifesto de {image}."
        )
    _validate_vsock_modules(modules, release)
    return modules


def _reuse_vsock_modules(base: Path, kernel: Path) -> list[tuple[str, bytes]]:
    """Reuse modules only from a verified image of this exact kernel."""
    if not base.is_dir():
        return []
    release = kernel_version(kernel)
    for child in sorted(base.iterdir(), reverse=True):
        if not child.is_dir() or child.name != release:
            continue
        try:
            return _verified_image_modules(child, kernel)
        except (IsolationUnavailableError, OSError):
            # An invalid donor is never a reason to try a different release.
            continue
    return []


def _installed_image_is_reusable(image: Path, kernel: Path, version: str) -> bool:
    """Validate a current installed image before returning without writes.

    In particular, this preserves --from-local for the existing 6.12.114
    builtin image even when its separate .config is not in /boot. No new
    manifest is written and an unknown status is never accepted.
    """
    release = kernel_version(kernel)
    if version != release:
        return False
    try:
        manifest = _read_image_manifest(image, release)
        _verify_image_sums(image)
        if _sha256_file(kernel) != _sha256_file(image / "vmlinuz"):
            return False
        if manifest["vsock"] == "module":
            _verified_image_modules(image, kernel)
            return True
        if manifest["vsock"] != "builtin":
            return False
        # If a config IS available, never trust a contradictory old label.
        config = kernel_config_values(kernel)
        return not config or config.get("CONFIG_VIRTIO_VSOCKETS") == "y"
    except (IsolationUnavailableError, OSError):
        return False


def collect_vsock_modules(kernel: Path) -> list[tuple[str, bytes]]:
    """Return verified guest modules; empty means PROVEN builtin only.

    Missing/unreadable config is an explicit unknown state and fails closed.
    """
    release = kernel_version(kernel)
    option = kernel_option(kernel, "CONFIG_VIRTIO_VSOCKETS")
    if option == "y":
        return []
    if option != "m":
        state = (
            "desconhecido: não foi possível provar CONFIG_VIRTIO_VSOCKETS=y ou =m"
            if option is None
            else f"indisponível: CONFIG_VIRTIO_VSOCKETS={option!r}"
        )
        raise IsolationUnavailableError(
            f"Suporte virtio-vsock do kernel '{release}' {state}. "
            "Fornece o .config correto com SANDBOXLAB_VM_KERNEL_CONFIG ou "
            "usa um kernel com CONFIG_VIRTIO_VSOCKETS=y. A imagem não foi "
            "instalada."
        )

    root = modules_root(kernel)
    module = find_module(root, VSOCK_MODULE)
    if module is None:
        raise IsolationUnavailableError(
            f"O kernel '{release}' declara CONFIG_VIRTIO_VSOCKETS=m, mas o "
            f"módulo obrigatório '{VSOCK_MODULE}.ko' não está em {root}.\n"
            "Resolves assim:\n"
            "  sudo apt install linux-modules-extra-$(uname -r)\n"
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
        name = path.name.removesuffix(".zst")
        out.append((name, raw))
    _validate_vsock_modules(out, release)
    return out


def _compile(src: Path, out: Path) -> None:
    try:
        proc = subprocess.run(
            [
                "gcc",
                "-static",
                "-O2",
                "-Wall",
                "-frandom-seed=sandboxlab-" + src.stem,
                "-ffile-prefix-map=" + str(src.parent) + "=.",
                "-fdebug-prefix-map=" + str(src.parent) + "=.",
                "-Wl,--build-id=none",
                "-o",
                str(out),
                str(src),
            ],
            capture_output=True,
            timeout=120,
            check=False,
            env={
                **os.environ,
                "LC_ALL": "C",
                "SOURCE_DATE_EPOCH": str(SOURCE_DATE_EPOCH),
                "TZ": "UTC",
                "ZERO_AR_DATE": "1",
            },
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise IsolationUnavailableError(
            f"Falha a executar gcc para compilar {src.name}: {exc}"
        ) from exc
    if proc.returncode != 0:
        raise IsolationUnavailableError(
            f"Falha a compilar {src.name}:\n"
            + proc.stderr.decode("utf-8", errors="replace")[:500]
        )
    if not out.is_file() or out.stat().st_size == 0:
        raise IsolationUnavailableError(
            f"gcc terminou sem produzir o executável esperado: {out}."
        )
    out.chmod(0o755)
    os.utime(out, (SOURCE_DATE_EPOCH, SOURCE_DATE_EPOCH))


def _cpio_header(ino: int, mode: int, size: int, name_len: int) -> bytes:
    """newc (SVR4) ASCII header: magic/ino/mode/uid/gid/nlink/mtime/
    filesize/devmajor/devminor/rdevmajor/rdevminor/namesize/checksum."""

    def f(v: int) -> bytes:
        return f"{v:08X}".encode("ascii")

    return (
        b"070701"
        + f(ino)
        + f(mode)
        + f(0)
        + f(0)
        + f(1)
        + f(0)
        + f(size)
        + f(0)
        + f(0)
        + f(0)
        + f(0)
        + f(name_len)
        + f(0)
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
        (
            "if [ -b /dev/vda ]; then "
            "/bin/busybox mount -t vfat -o ro /dev/vda /inputs 2>/dev/null; fi"
        ),
        # 9p is negotiated by the host in image.json and enabled explicitly
        # on the kernel command line. Mount errors are fatal: never execute a
        # request against a missing export or silently switch to another root.
        "if /bin/busybox grep -q 'sandboxlab_9p=1' /proc/cmdline; then",
        "  /bin/busybox mkdir -p /usr /bundle",
        (
            "  /bin/busybox mount -t 9p "
            "-o trans=virtio,version=9p2000.L,ro,nosuid,nodev hostusr /usr || "
            "{ echo 'sandboxlab: FALHA mount 9p hostusr /usr' >&2; "
            "/bin/busybox poweroff -f; exit 1; }"
        ),
        (
            "  /bin/busybox mount -t 9p "
            "-o trans=virtio,version=9p2000.L,ro,nosuid,nodev payload /sandbox || "
            "{ echo 'sandboxlab: FALHA mount 9p payload /sandbox' >&2; "
            "/bin/busybox poweroff -f; exit 1; }"
        ),
        (
            "  /bin/busybox mount -t 9p "
            "-o trans=virtio,version=9p2000.L,ro,nosuid,nodev bundle /bundle || "
            "{ echo 'sandboxlab: FALHA mount 9p bundle /bundle' >&2; "
            "/bin/busybox poweroff -f; exit 1; }"
        ),
        "fi",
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
    module_names = [_validate_module_name(name) for name, _ in modules]
    if len(module_names) != len(set(module_names)):
        raise IsolationUnavailableError("Há módulos duplicados no initramfs.")
    out = io.BytesIO()
    ino = 100
    # Directories first: the kernel's initramfs unpacker does not create
    # the parent directories of a file by itself.
    _cpio_add_dir(out, ino, "bin")
    ino += 1
    if module_names:
        _cpio_add_dir(out, ino, "modules")
        ino += 1
    # The dynamically linked host /usr export supplies the ELF loader and
    # libraries at their conventional absolute paths. These links are broken
    # in legacy mode (where /usr is deliberately absent) and harmless there.
    for name, target in (("lib", "usr/lib"), ("lib64", "usr/lib64")):
        _cpio_add(out, ino, 0o120777, name, target.encode("ascii"))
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
    # GzipFile (rather than zlib's mtime=0 shortcut) also fixes the OS byte,
    # making the bytes stable across supported Python/zlib implementations.
    compressed = io.BytesIO()
    with gzip.GzipFile(
        filename="", mode="wb", fileobj=compressed, compresslevel=9, mtime=0
    ) as fh:
        fh.write(out.getvalue())
    return compressed.getvalue()


def activate_staged_image(staging: Path, dest: Path, *, replace: bool) -> Path:
    """Atomically activate staging, restoring the old image on rename failure."""
    occupied = dest.is_symlink() or dest.exists()
    if occupied and not replace:
        raise IsolationUnavailableError(f"A imagem {dest} já existe; usa update.")
    if dest.is_symlink():
        raise IsolationUnavailableError(f"Destino de imagem inseguro: {dest}.")
    backup: Path | None = None
    try:
        if occupied:
            backup = dest.with_name(f".{dest.name}.rollback-{uuid.uuid4().hex}")
            os.replace(dest, backup)
        try:
            os.replace(staging, dest)
        except OSError:
            if backup is not None:
                os.replace(backup, dest)
                backup = None
            raise
    except OSError as exc:
        raise IsolationUnavailableError(
            f"Falha a activar {dest}; a versão anterior foi preservada: {exc}"
        ) from exc
    if backup is not None:
        shutil.rmtree(backup)
    return dest


def build_local_image(
    version: str | None = None,
    dest_base: Path | None = None,
    kernel: Path | None = None,
    force: bool = False,
    kernel_profile: str | None = None,
) -> Path:
    """Build offline in staging and atomically install a reproducible image."""
    for tool in _REQUIRED_TOOLS:
        if shutil.which(tool) is None:
            raise IsolationUnavailableError(
                f"Falta '{tool}' para construir a imagem localmente. "
                "Instala-o com o gestor de pacotes (ex.: build-essential). "
                "Não existe repositório público de imagens configurado."
            )
    busybox = shutil.which("busybox")
    if busybox is None:
        raise IsolationUnavailableError(
            "Falta o busybox (estático). Instala com: sudo apt install busybox-static"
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

    src_dir = Path(__file__).parent
    release = kernel_version(kernel)
    version = _validate_version(version or release)
    dest_base = dest_base or vm_dir()
    dest = dest_base / version
    if not force and _installed_image_is_reusable(dest, kernel, version):
        return dest

    vsock = "builtin" if kernel_has_vsock_builtin(kernel) else "module"
    ninep = kernel_9p_status(kernel)
    try:
        guest_modules = collect_vsock_modules(kernel)
    except IsolationUnavailableError as exc:
        guest_modules = _reuse_vsock_modules(dest_base, kernel)
        if not guest_modules:
            raise IsolationUnavailableError(
                exc.message
                + "\nTambém não encontrei uma imagem dadora íntegra do mesmo "
                "kernel, com SHA-256 e vermagic compatíveis."
            ) from exc
        vsock = "module"

    # Only proven inputs allow even the staging parent to be created. All
    # writes stay on the destination filesystem so activation is atomic.
    dest_base.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{version}.build-", dir=dest_base))
    work = staging / ".work"
    work.mkdir()
    try:
        _compile(src_dir / "init.c", work / "init")  # sanity: compiles
        _compile(src_dir / "agent.c", work / "agent")
        agent_bytes = (work / "agent").read_bytes()
        busybox_bytes = Path(busybox).read_bytes()
        shutil.copyfile(kernel, staging / "vmlinuz")
        initrd = build_initramfs(agent_bytes, busybox_bytes, guest_modules)
        (staging / "initrd.img").write_bytes(initrd)
        shutil.rmtree(work)
        for artefact in (staging / "vmlinuz", staging / "initrd.img"):
            artefact.chmod(0o644)
            os.utime(artefact, (SOURCE_DATE_EPOCH, SOURCE_DATE_EPOCH))
        source_hashes = {
            name: _sha256_file(src_dir / name) for name in ("agent.c", "init.c")
        }
        _write_manifest(
            staging,
            version,
            guest_modules,
            vsock,
            ninep,
            agent_bytes=agent_bytes,
            busybox_bytes=busybox_bytes,
            kernel_release=release,
            source_hashes=source_hashes,
            kernel_profile=kernel_profile
            or os.environ.get("SANDBOXLAB_VM_KERNEL_PROFILE", "standard"),
        )
        verify_image_integrity(staging)
        return activate_staged_image(staging, dest, replace=True)
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)


def _hash_record(data: bytes) -> dict[str, int | str]:
    return {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


def _sbom_hash(digest: str) -> list[dict[str, str]]:
    return [{"alg": "SHA-256", "content": digest}]


def _write_manifest(
    dest: Path,
    version: str,
    modules: list[tuple[str, bytes]] | None = None,
    vsock: str | None = None,
    ninep: str = "unknown",
    *,
    agent_bytes: bytes | None = None,
    busybox_bytes: bytes | None = None,
    kernel_release: str | None = None,
    source_hashes: dict[str, str] | None = None,
    kernel_profile: str = "standard",
) -> None:
    """Write canonical image.json, CycloneDX sbom.json and SHA256SUMS."""
    if kernel_profile not in ("standard", "minimal"):
        raise IsolationUnavailableError(
            f"Perfil de kernel desconhecido: {kernel_profile!r}."
        )
    modules = modules or []
    _validate_version(version)
    names = [_validate_module_name(name) for name, _ in modules]
    vsock = vsock or ("module" if modules else "unknown")
    if vsock not in _VSOCK_STATUSES:
        raise IsolationUnavailableError(f"Estado vsock inválido: {vsock!r}.")
    if ninep not in _NINEP_STATUSES:
        raise IsolationUnavailableError(f"Estado 9p inválido: {ninep!r}.")
    if (
        (vsock == "builtin" and modules)
        or (vsock == "module" and not modules)
        or (vsock == "unknown" and modules)
    ):
        raise IsolationUnavailableError(
            f"Estado vsock '{vsock}' incoerente com os módulos {names}."
        )

    artifacts: dict[str, dict[str, int | str]] = {}
    for name in ("vmlinuz", "initrd.img"):
        path = dest / name
        if path.is_file() and not path.is_symlink():
            artifacts[name] = _hash_record(path.read_bytes())
    manifest = {
        "schema_version": 1,
        "version": version,
        # Acceleration is detected at runtime; recording host access here made
        # otherwise identical builds differ and was never used to select KVM.
        "accel": "auto",
        "layout": "initramfs+host-kernel (sem rootfs Alpine; D23)",
        "kernel_profile": kernel_profile,
        "vsock": vsock,
        "9p": ninep,
        "guest_modules": names,
        "artifacts": artifacts,
        "build": {
            "source_date_epoch": SOURCE_DATE_EPOCH,
            "cpio": "newc",
            "compression": "gzip",
            "file_mode": "0644",
        },
    }
    if agent_bytes is not None:
        manifest["agent"] = _hash_record(agent_bytes)

    components: list[dict] = []
    if "vmlinuz" in artifacts:
        components.append(
            {
                "type": "firmware",
                "bom-ref": "kernel",
                "name": "linux-kernel",
                "version": kernel_release or version,
                "hashes": _sbom_hash(artifacts["vmlinuz"]["sha256"]),
                "properties": [{"name": "sandboxlab:path", "value": "vmlinuz"}],
            }
        )
    if agent_bytes is not None:
        agent_hash = hashlib.sha256(agent_bytes).hexdigest()
        properties = [
            {"name": "sandboxlab:path", "value": "initramfs:/agent"},
            {"name": "sandboxlab:mode", "value": "0755"},
        ]
        for name, digest in sorted((source_hashes or {}).items()):
            properties.append(
                {"name": f"sandboxlab:source-sha256:{name}", "value": digest}
            )
        components.append(
            {
                "type": "application",
                "bom-ref": "agent",
                "name": "sandboxlab-agent",
                "version": __version__,
                "hashes": _sbom_hash(agent_hash),
                "properties": properties,
            }
        )
    if busybox_bytes is not None:
        components.append(
            {
                "type": "application",
                "bom-ref": "busybox",
                "name": "busybox",
                "version": "unknown",
                "hashes": _sbom_hash(hashlib.sha256(busybox_bytes).hexdigest()),
                "properties": [
                    {"name": "sandboxlab:path", "value": "initramfs:/bin/busybox"}
                ],
            }
        )
    if "initrd.img" in artifacts:
        components.append(
            {
                "type": "firmware",
                "bom-ref": "initramfs",
                "name": "initramfs",
                "version": version,
                "hashes": _sbom_hash(artifacts["initrd.img"]["sha256"]),
                "properties": [
                    {"name": "sandboxlab:path", "value": "initrd.img"},
                    *[
                        {"name": "sandboxlab:module-order", "value": name}
                        for name in names
                    ],
                ],
            }
        )
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "firmware",
                "name": "sandboxlab-microvm",
                "version": version,
            },
            "properties": [
                {
                    "name": "sandboxlab:source-date-epoch",
                    "value": str(SOURCE_DATE_EPOCH),
                }
            ],
        },
        "components": components,
    }
    _write_canonical_json(dest / MANIFEST_NAME, manifest)
    _write_canonical_json(dest / SBOM_NAME, sbom)
    lines = []
    for name in sorted(IMAGE_FILES):
        path = dest / name
        if path.is_file() and not path.is_symlink():
            lines.append(f"{_sha256_file(path)}  {name}")
    sums = dest / SUMS_NAME
    sums.write_text("\n".join(lines) + "\n", encoding="utf-8")
    sums.chmod(0o644)
    os.utime(sums, (SOURCE_DATE_EPOCH, SOURCE_DATE_EPOCH))
    # Never leave a stale signature after changing signed content.
    (dest / "SHA256SUMS.minisig").unlink(missing_ok=True)
