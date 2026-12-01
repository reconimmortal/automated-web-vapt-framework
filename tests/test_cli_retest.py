from types import SimpleNamespace
from unittest.mock import MagicMock

from modules.database_manager import db_manager
import run


def test_cli_retest_target_mismatch_stops_before_creating_or_running_assessment(mocker):
    mocker.patch.object(run, "validate_target", return_value={
        "is_valid": True,
        "normalized_url": "https://different.example/",
        "scheme": "https",
        "hostname": "different.example",
        "port": 443,
        "ip_address": None,
    })
    mocker.patch.object(db_manager, "get_assessment", return_value={
        "status": "COMPLETED",
        "normalized_url": "https://baseline.example/",
    })
    create_assessment = mocker.patch.object(db_manager, "create_assessment")
    execute_pipeline = mocker.patch.object(run, "execute_pipeline")
    args = SimpleNamespace(
        target="https://different.example/",
        check_dns=False,
        authorize=True,
        retest_before="baseline-id",
    )

    result = run.run_cli_assessment(args, MagicMock())

    assert result == 2
    create_assessment.assert_not_called()
    execute_pipeline.assert_not_called()
