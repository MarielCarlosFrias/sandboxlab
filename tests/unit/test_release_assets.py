"""Static checks for publish-ready repository assets."""

from __future__ import annotations

from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml", reason="pyyaml necessário para validar YAML")

ROOT = Path(__file__).resolve().parents[2]


def test_release_workflow_publishes_on_tag_with_oidc_and_no_secrets():
    text = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    workflow = yaml.safe_load(text)
    # YAML 1.1 lê a chave "on" como booleano True.
    triggers = workflow.get("on", workflow.get(True))
    assert triggers["push"]["tags"] == ["v*"]
    assert workflow["permissions"]["id-token"] == "write"
    assert "secrets." not in text
    jobs = workflow["jobs"]
    assert "pypa/gh-action-pypi-publish" in text
    assert jobs["pypi"]["environment"] == "pypi"
    assert jobs["pypi"]["needs"] == ["build", "test"]
    assert "twine check dist/*" in text
    assert "python -m build --wheel --sdist" in text
    assert "files: dist/*" in text


def test_issue_templates_are_valid_yaml():
    templates = sorted((ROOT / ".github/ISSUE_TEMPLATE").glob("*.yml"))
    assert {p.name for p in templates} >= {"bug_report.yml", "feature_request.yml"}
    for template in templates:
        data = yaml.safe_load(template.read_text(encoding="utf-8"))
        if template.name == "config.yml":
            continue
        assert data["name"]
        assert data["body"]


def test_readme_has_public_install_instructions():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "pip install sandboxlab" in readme
    assert "sandboxlab[api]" in readme
    assert "sandboxlab doctor" in readme


def test_repo_docs_exist_and_docs_index_links_resolve():
    for name in ("CONTRIBUTING.md", "RELEASE.md", "CHANGELOG.md", "LICENSE"):
        assert (ROOT / name).is_file(), name
    index = (ROOT / "docs/README.md").read_text(encoding="utf-8")
    for line in index.splitlines():
        if "](" not in line:
            continue
        target = line.split("](", 1)[1].split(")", 1)[0]
        if target.startswith("http"):
            continue
        assert (ROOT / "docs" / target).resolve().exists(), target


def test_release_checklist_covers_remote_pypi_and_honest_validation():
    text = (ROOT / "RELEASE.md").read_text(encoding="utf-8")
    for needle in (
        "git remote add origin",
        "Trusted Publishing",
        "twine check dist/*",
        "vm install --from-local",
        "real evidence from those systems",
    ):
        assert needle in text
