"""Backend registry and selection (spec sections 6 step 4, 8).

Selection always prefers the lightest backend that satisfies the profile
(spec section 2.1): the registry is ordered from lightest to heaviest.
"""

from __future__ import annotations

import sys

from ..core.errors import IsolationUnavailableError
from ..core.models import Capabilities, Profile
from .base import Backend


def _available_backends(caps: Capabilities) -> list[Backend]:
    """Instantiate and filter backends for this machine, lightest first."""
    candidates: list[Backend] = []
    if sys.platform.startswith("linux"):
        from .bwrap import BwrapBackend
        from .podman import PodmanBackend
        from .qemu_vm import QemuVmBackend

        candidates = [BwrapBackend(), QemuVmBackend(), PodmanBackend()]
    elif sys.platform.startswith("win"):
        from .job_objects import JobObjectsBackend
        from .qemu_vm import QemuVmBackend
        from .windows_sandbox import WindowsSandboxBackend
        from .wsl import WslBackend

        # Lightest first (spec §2.1.3); Job Objects is level 4 (weak).
        candidates = [
            QemuVmBackend(),
            WslBackend(),
            WindowsSandboxBackend(),
            JobObjectsBackend(),
        ]
    return [b for b in candidates if b.is_available(caps)]


def select_backend(
    caps: Capabilities, profile: Profile, allow_weak: bool = False
) -> Backend:
    available = _available_backends(caps)
    if profile.backend:
        available = [
            backend for backend in available if backend.name == profile.backend
        ]
    # Lightest first; skip backends too weak, unless explicitly allowed.
    for backend in available:
        if backend.isolation_level <= profile.min_isolation_level:
            if backend.isolation_level == 4 and not allow_weak:
                continue
            return backend
    best = min((b.isolation_level for b in available), default=None)
    missing = "" if best is None else f" O melhor existente é nível {best}."
    vm_hint = (
        " Instala a microVM com: sandboxlab vm install (requer KVM/WHPX)."
        if profile.min_isolation_level == 0
        else ""
    )
    backend_hint = (
        f" A seleção está limitada ao backend '{profile.backend}'; verifica "
        "a disponibilidade e o nível de isolamento exigido."
        if profile.backend
        else ""
    )
    raise IsolationUnavailableError(
        f"Nenhum backend cumpre o isolamento nível "
        f"{profile.min_isolation_level} exigido pelo perfil "
        f"'{profile.name}'.{missing}{vm_hint}{backend_hint} "
        "Veja `sandboxlab probe` para perceber o que falta nesta máquina."
    )
