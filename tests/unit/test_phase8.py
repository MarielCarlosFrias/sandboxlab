"""Unit tests: staging cache (fase 8) + light mode + writable paths."""

import os
from pathlib import Path

import pytest

from sandboxlab.backends.base import RunContext
from sandboxlab.backends.bwrap import build_argv
from sandboxlab.core import staging
from sandboxlab.core.errors import InvalidRequestError
from sandboxlab.core.models import Capabilities, Profile, RunRequest


@pytest.fixture
def cache_root(tmp_path, monkeypatch):
    monkeypatch.setattr(staging, "data_dir", lambda: tmp_path / "data")
    return tmp_path / "data" / staging.CACHE_SUBDIR


def _ctx(tmp_path) -> RunContext:
    (tmp_path / "input").mkdir(exist_ok=True)
    (tmp_path / "work").mkdir(exist_ok=True)
    ctx = RunContext(
        run_id="t1",
        workdir=tmp_path,
        sandbox_dir=tmp_path / "input",
        writable_dir=tmp_path / "work",
    )
    ctx.extra["program_argv"] = ["/sandbox/prog"]
    return ctx


def _req(tmp_path, **kw) -> RunRequest:
    binary = tmp_path / "prog"
    binary.write_bytes(b"\x7fELF-fake" + kw.pop("content", b""))
    return RunRequest(binary=binary, **kw)


def test_cache_reuses_content_with_private_inodes(cache_root, tmp_path):
    req = _req(tmp_path)
    dest1 = tmp_path / "d1"
    dest1.mkdir()
    key = staging.stage_with_cache(req.binary, [], dest1)
    assert cache_root.is_dir() and len(list(cache_root.iterdir())) == 1

    dest2 = tmp_path / "d2"
    dest2.mkdir()
    staging.stage_with_cache(req.binary, [], dest2)  # same content

    staged = dest2 / "prog"
    cached = cache_root / key / "prog"
    assert staged.is_file()
    assert staged.read_bytes() == req.binary.read_bytes()
    assert not os.path.samestat(req.binary.stat(), cached.stat())
    assert not os.path.samestat(cached.stat(), staged.stat())
    assert not os.path.samestat(req.binary.stat(), staged.stat())


def test_staging_chmod_preserves_original_and_cache_modes(cache_root, tmp_path):
    """Regression: the backend chmod must only change its private copy."""
    req = _req(tmp_path)
    req.binary.chmod(0o640)
    dest = tmp_path / "dest"
    dest.mkdir()

    key = staging.stage_with_cache(req.binary, [], dest)
    staged = dest / "prog"
    cached = cache_root / key / "prog"
    staged.chmod(0o755)  # exactly what the bwrap backend does next

    assert req.binary.stat().st_mode & 0o777 == 0o640
    assert cached.stat().st_mode & 0o777 == 0o640
    assert staged.stat().st_mode & 0o777 == 0o755


def test_staging_replaces_a_preexisting_hardlink_before_chmod(cache_root, tmp_path):
    req = _req(tmp_path)
    req.binary.chmod(0o640)
    dest = tmp_path / "dest"
    dest.mkdir()
    os.link(req.binary, dest / "prog")

    key = staging.stage_with_cache(req.binary, [], dest)
    (dest / "prog").chmod(0o755)

    assert req.binary.stat().st_mode & 0o777 == 0o640
    assert (cache_root / key / "prog").stat().st_mode & 0o777 == 0o640


def test_staging_replaces_symlink_without_touching_external_mode(cache_root, tmp_path):
    req = _req(tmp_path)
    req.binary.chmod(0o640)
    external = tmp_path / "external"
    external.write_text("não alterar")
    external.chmod(0o600)
    dest = tmp_path / "dest"
    dest.mkdir()
    (dest / "prog").symlink_to(external)

    staging.stage_with_cache(req.binary, [], dest)
    (dest / "prog").chmod(0o755)

    assert not (dest / "prog").is_symlink()
    assert (dest / "prog").read_bytes() == req.binary.read_bytes()
    assert external.read_text() == "não alterar"
    assert external.stat().st_mode & 0o777 == 0o600
    assert req.binary.stat().st_mode & 0o777 == 0o640


def test_cache_different_content_new_entry(cache_root, tmp_path):
    d1 = tmp_path / "a"
    d1.mkdir()
    staging.stage_with_cache(_req(tmp_path, content=b"v1").binary, [], d1)
    d2 = tmp_path / "b"
    d2.mkdir()
    staging.stage_with_cache(_req(tmp_path, content=b"v2").binary, [], d2)
    assert len(list(cache_root.iterdir())) == 2


def test_cache_with_inputs_keyed_by_name_and_hash(cache_root, tmp_path):
    inp = tmp_path / "dados.txt"
    inp.write_text("1")
    d1 = tmp_path / "c"
    d1.mkdir()
    staging.stage_with_cache(_req(tmp_path).binary, [inp], d1)
    d2 = tmp_path / "d"
    d2.mkdir()
    staging.stage_with_cache(_req(tmp_path).binary, [inp], d2)
    assert len(list(cache_root.iterdir())) == 1  # same binary+input → 1 entry
    assert (d2 / "dados.txt").is_file()


def test_prune_keeps_lru(cache_root, tmp_path, monkeypatch):
    monkeypatch.setattr(staging, "MAX_CACHE_ENTRIES", 2)
    for i in range(4):
        d = tmp_path / f"run{i}"
        d.mkdir()
        staging.stage_with_cache(_req(tmp_path, content=f"v{i}".encode()).binary, [], d)
    assert len(list(cache_root.iterdir())) <= 2


def test_clear_cache(cache_root, tmp_path):
    d = tmp_path / "x"
    d.mkdir()
    staging.stage_with_cache(_req(tmp_path).binary, [], d)
    freed = staging.clear_cache()
    assert freed == 1 and not cache_root.exists()


# --- light mode (§15) --------------------------------------------------------


def test_light_mode_skips_strace(tmp_path, monkeypatch):
    import sandboxlab.backends.bwrap as bw

    monkeypatch.setattr(bw, "strace_available", lambda: True)
    caps = Capabilities(platform="linux", systemd_run_user=False)
    req = _req(tmp_path).model_copy(update={"light": True})
    argv, notes = build_argv(req, _ctx(tmp_path), Profile(name="strict"), caps, 5)
    assert "strace" not in argv
    assert any("modo leve" in n for n in notes)


def test_normal_mode_keeps_strace(tmp_path, monkeypatch):
    import sandboxlab.backends.bwrap as bw

    monkeypatch.setattr(bw, "strace_available", lambda: True)
    caps = Capabilities(platform="linux", systemd_run_user=False)
    argv, _ = build_argv(
        _req(tmp_path), _ctx(tmp_path), Profile(name="strict"), caps, 5
    )
    assert "strace" in argv


# --- fs_writable_paths (§9 build) --------------------------------------------


def test_writable_paths_bound_under_work(tmp_path):
    caps = Capabilities(platform="linux", systemd_run_user=False)
    proj = tmp_path / "projeto"
    proj.mkdir()
    req = _req(tmp_path).model_copy(update={"fs_writable_paths": [proj]})
    argv, _ = build_argv(req, _ctx(tmp_path), Profile(name="build"), caps, 5)
    joined = " ".join(argv)
    assert "--bind" in argv
    assert str(proj) in joined
    assert "/work/extra0" in joined


def test_engine_rejects_root_and_home_as_writable(tmp_path, monkeypatch):
    from sandboxlab.core import engine

    home = Path.home().resolve()
    for bad in (Path("/"), home):
        req = RunRequest(binary=tmp_path / "prog").model_copy(
            update={"fs_writable_paths": [bad]}
        )
        with pytest.raises(InvalidRequestError):
            engine._validate_writable_paths(req)


def test_engine_accepts_valid_writable_dir(tmp_path):
    from sandboxlab.core import engine

    proj = tmp_path / "proj"
    proj.mkdir()
    req = RunRequest(binary=tmp_path / "prog").model_copy(
        update={"fs_writable_paths": [proj]}
    )
    out = engine._validate_writable_paths(req)
    assert out.fs_writable_paths == [proj.resolve()]


def test_parallel_staging_never_loses_files(cache_root, tmp_path):
    """Regression: 4 threads staging the SAME binary concurrently must all
    end with the staged file present (the race found by the escape suite)."""
    from concurrent.futures import ThreadPoolExecutor

    req = _req(tmp_path)
    dests = []
    for i in range(4):
        d = tmp_path / f"par{i}"
        d.mkdir()
        dests.append(d)

    with ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda d: staging.stage_with_cache(req.binary, [], d), dests))

    for d in dests:
        assert (d / req.binary.name).is_file(), f"staging perdeu o ficheiro em {d}"
