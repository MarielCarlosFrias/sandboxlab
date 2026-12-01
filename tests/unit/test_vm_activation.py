"""Atomic image activation and version-discovery tests."""

from __future__ import annotations

import pytest

from sandboxlab.core.errors import IsolationUnavailableError
from sandboxlab.vm import build


def test_activation_replaces_image_and_removes_backup(tmp_path):
    destination = tmp_path / "image"
    destination.mkdir()
    (destination / "vmlinuz").write_bytes(b"old")
    staging = tmp_path / "staging"
    staging.mkdir()
    (staging / "vmlinuz").write_bytes(b"new")

    assert (
        build.activate_staged_image(staging, destination, replace=True) == destination
    )
    assert (destination / "vmlinuz").read_bytes() == b"new"
    assert not staging.exists()
    assert list(tmp_path.glob(".image.rollback-*")) == []


def test_activation_restores_previous_image_on_rename_failure(tmp_path, monkeypatch):
    destination = tmp_path / "image"
    destination.mkdir()
    (destination / "vmlinuz").write_bytes(b"old")
    staging = tmp_path / "staging"
    staging.mkdir()
    (staging / "vmlinuz").write_bytes(b"new")
    original = build.os.replace

    def fail_staging(source, target):
        if source == staging:
            raise OSError("simulated activation failure")
        return original(source, target)

    monkeypatch.setattr(build.os, "replace", fail_staging)
    with pytest.raises(IsolationUnavailableError, match="versão anterior"):
        build.activate_staged_image(staging, destination, replace=True)
    assert (destination / "vmlinuz").read_bytes() == b"old"
    assert list(tmp_path.glob(".image.rollback-*")) == []


def test_initramfs_is_reproducible():
    first = build.build_initramfs(b"AGENT", b"BUSYBOX", [])
    second = build.build_initramfs(b"AGENT", b"BUSYBOX", [])
    assert first == second


def test_bzimage_version_uses_kernel_release_file(tmp_path):
    kernel = tmp_path / "arch" / "x86" / "boot" / "bzImage"
    kernel.parent.mkdir(parents=True)
    kernel.write_bytes(b"KERNEL")
    release = tmp_path / "include" / "config" / "kernel.release"
    release.parent.mkdir(parents=True)
    release.write_text("6.12.114\n", encoding="utf-8")

    assert build.kernel_version(kernel) == "6.12.114"
