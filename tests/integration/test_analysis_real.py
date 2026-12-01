"""Real post-execution analysis over two isolated Linux runs."""

import pytest

from sandboxlab.core.analysis import compare_reports, verify_report
from sandboxlab.core.engine import run as core_run
from sandboxlab.core.models import RunRequest

pytestmark = pytest.mark.needs_bwrap


def test_compare_and_verify_real_reports(tmp_path):
    program = tmp_path / "stable.py"
    program.write_text(
        "import sys\nsys.stdout.write('stable output\\n')\n",
        encoding="utf-8",
    )
    left = core_run(RunRequest(binary=program))
    right = core_run(RunRequest(binary=program))

    comparison = compare_reports(left, right)
    assert comparison["complete"] is True
    assert comparison["same_request"] is True
    assert comparison["result"]["equal"] is True
    assert comparison["output"]["equal"] is True
    assert comparison["filesystem"]["equal"] is True
    assert comparison["network"]["equal"] is True
    assert comparison["classification"] in {"identical", "changed"}

    verification = verify_report(
        right,
        require_exit=0,
        max_risk="low",
        forbid_network=True,
        forbid_file_changes=True,
    )
    assert verification["ok"] is True
