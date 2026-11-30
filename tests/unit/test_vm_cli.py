"""CLI vm: status shows manifest facts and install refreshes the probe."""

import json

from typer.testing import CliRunner

from sandboxlab.cli.vm import vm_app
from sandboxlab.core import config

runner = CliRunner()


def _write_image(root, version="6.12.114"):
    image = root / version
    image.mkdir(parents=True)
    (image / "image.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "version": version,
                "accel": "auto",
                "kernel_profile": "minimal",
                "vsock": "builtin",
                "9p": "on",
            }
        ),
        encoding="utf-8",
    )
    (image / "vmlinuz").write_bytes(b"kernel")
    (image / "initrd.img").write_bytes(b"initrd")
    return image


def test_vm_status_shows_vsock_kernel_profile_and_signature(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "vm_dir", lambda: tmp_path)
    image = _write_image(tmp_path)
    (image / "SHA256SUMS.minisig").write_text("sig", encoding="utf-8")

    result = runner.invoke(vm_app, ["status"])
    assert result.exit_code == 0, result.output
    assert "vsock=builtin" in result.output
    assert "kernel=6.12.114" in result.output
    assert "perfil=minimal" in result.output
    assert "9p=on" in result.output
    assert "assinatura=presente" in result.output


def test_vm_install_refreshes_probe_cache(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "vm_dir", lambda: tmp_path)
    image = _write_image(tmp_path)

    calls = []

    def fake_build(from_local, kernel, replace):
        return image

    import sandboxlab.cli.vm as vmcli
    import sandboxlab.probe as probe_mod

    monkeypatch.setattr(vmcli, "_build", fake_build)
    monkeypatch.setattr(
        probe_mod,
        "get_capabilities",
        lambda refresh=False: calls.append(refresh) or None,
    )
    # the CLI imports get_capabilities lazily from ..probe at call time
    monkeypatch.setattr(
        "sandboxlab.cli.vm.get_capabilities",
        lambda refresh=False: calls.append(refresh) or None,
        raising=False,
    )

    result = runner.invoke(vm_app, ["install", "--from-local"])
    assert result.exit_code == 0, result.output
    assert True in calls, "install must refresh the probe cache"
    assert "Probe atualizada" in result.output
