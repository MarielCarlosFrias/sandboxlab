"""Distribution tests for guest sources and platform dependencies."""

from __future__ import annotations

import ast
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
GUEST_SOURCES = ("agent.c", "init.c")
WEB_SOURCES = ("index.html", "app.css", "app.js")


@pytest.fixture(scope="session")
def distributions(tmp_path_factory) -> dict[str, Path]:
    pytest.importorskip(
        "build.__main__",
        reason="o extra dev (python-build) é necessário para testar packaging",
    )
    output = tmp_path_factory.mktemp("distributions")
    built = subprocess.run(
        [
            sys.executable,
            "-m",
            "build",
            "--no-isolation",
            "--wheel",
            "--sdist",
            "--outdir",
            str(output),
            str(ROOT),
        ],
        cwd=ROOT,
        capture_output=True,
        timeout=180,
        check=False,
    )
    assert built.returncode == 0, (built.stdout + b"\n" + built.stderr).decode(
        "utf-8", errors="replace"
    )[-4000:]
    wheels = list(output.glob("*.whl"))
    sdists = list(output.glob("*.tar.gz"))
    assert len(wheels) == len(sdists) == 1
    return {"wheel": wheels[0], "sdist": sdists[0]}


def test_wheel_and_sdist_contain_guest_c_sources(distributions):
    with zipfile.ZipFile(distributions["wheel"]) as wheel:
        names = set(wheel.namelist())
        for source in GUEST_SOURCES:
            assert f"sandboxlab/vm/{source}" in names
        metadata_name = next(
            name for name in names if name.endswith(".dist-info/METADATA")
        )
        metadata = wheel.read(metadata_name).decode("utf-8")
        for name in WEB_SOURCES:
            assert f"sandboxlab/web/static/{name}" in names

    with tarfile.open(distributions["sdist"], "r:gz") as sdist:
        names = set(sdist.getnames())
        for source in GUEST_SOURCES:
            assert any(
                name.endswith(f"/src/sandboxlab/vm/{source}") for name in names
            ), f"{source} em falta no sdist"
        for name in WEB_SOURCES:
            assert any(
                member.endswith(f"/src/sandboxlab/web/static/{name}")
                for member in names
            ), f"{name} em falta no sdist"

    requirement = next(
        (
            line
            for line in metadata.splitlines()
            if line.startswith("Requires-Dist: pywin32")
        ),
        None,
    )
    assert requirement is not None
    assert "sys_platform" in requirement and "win32" in requirement


@pytest.mark.parametrize("spec_name", ["sandboxlab.spec", "sandboxlab-gui.spec"])
def test_pyinstaller_specs_bundle_each_guest_c_source(spec_name):
    tree = ast.parse((ROOT / spec_name).read_text(encoding="utf-8"))
    analysis = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "Analysis"
    )
    datas_keyword = next(
        keyword for keyword in analysis.keywords if keyword.arg == "datas"
    )
    datas = set(ast.literal_eval(datas_keyword.value))
    for source in GUEST_SOURCES:
        assert (f"src/sandboxlab/vm/{source}", "sandboxlab/vm") in datas
    assert ("src/sandboxlab/web/static", "sandboxlab/web/static") in datas


def test_wheel_metadata_is_publish_ready(distributions):
    import tomllib

    with zipfile.ZipFile(distributions["wheel"]) as wheel:
        names = set(wheel.namelist())
        metadata_name = next(
            name for name in names if name.endswith(".dist-info/METADATA")
        )
        metadata = wheel.read(metadata_name).decode("utf-8")
        assert any(
            name.endswith(".dist-info/licenses/LICENSE") for name in names
        ), "LICENSE em falta no wheel"

    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject["project"]
    assert project["license"] == "MIT"
    assert project["keywords"]
    assert any("POSIX :: Linux" in c for c in project["classifiers"]
    )
    assert any("Microsoft :: Windows" in c for c in project["classifiers"]
    )
    assert "License-Expression: MIT" in metadata
    assert "Classifier: Operating System :: POSIX :: Linux" in metadata
    assert "Classifier: Operating System :: Microsoft :: Windows" in metadata
    assert "Keywords:" in metadata


def test_version_is_consistent_across_package_pyproject_and_changelog():
    import re
    import tomllib

    from sandboxlab import __version__

    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == __version__
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    heading = "## [" + __version__ + "]"
    assert heading in changelog, "CHANGELOG.md sem entrada para a versão atual"
