"""The maintained usage guide must expose the implemented user-facing features."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_usage_guide_covers_real_user_workflows():
    text = (ROOT / "docs/USAGE.md").read_text(encoding="utf-8")
    for command in (
        "sandboxlab doctor",
        "sandboxlab guide",
        "sandboxlab jobs submit",
        "sandboxlab jobs work",
        "sandboxlab policy evaluate",
        "sandboxlab schedule run-once --agent worker",
        "sandboxlab agents run llm-worker",
        "sandboxlab benchmark --include-vm --include-warm-pool",
        "./scripts/ci_local.sh",
    ):
        assert command in text
    assert "SANDBOXLAB_LLM_ENDPOINT" in text
    assert "127.0.0.1:8765/web" in text
    assert "CI remoto ainda não foi" in text
    assert "executado porque este checkout" in text


def test_readme_no_longer_describes_features_as_future_phases():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "docs/USAGE.md" in text
    assert "fase 7" not in text
    assert "fase 10" not in text
    assert "12 verificações" in text
