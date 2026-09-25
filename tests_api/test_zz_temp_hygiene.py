"""AC-A.12 temp hygiene. Named test_zz_ so it runs LAST in the tests_api session: after every
upload of the run, no ``lm-api-*`` staging directory created during the run may remain."""

from __future__ import annotations

import tempfile
from pathlib import Path

from conftest import PRE_EXISTING_STAGE_DIRS, STAGE_GLOB


def _stage_dirs() -> set[str]:
    return {p.name for p in Path(tempfile.gettempdir()).glob(STAGE_GLOB)}


def test_positive_control_the_glob_sees_a_live_staging_directory():
    with tempfile.TemporaryDirectory(prefix="lm-api-") as live:
        assert Path(live).name in _stage_dirs()
    assert Path(live).name not in _stage_dirs()


def test_AC_A12_no_staging_directory_created_during_the_run_remains():
    leaked = sorted(_stage_dirs() - PRE_EXISTING_STAGE_DIRS)
    print("lm-api-* dirs leaked during the run:", len(leaked))
    assert leaked == []
