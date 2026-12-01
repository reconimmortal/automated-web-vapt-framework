from config import config


def test_localhost_is_denied_when_lab_mode_is_set_in_environment(
    monkeypatch,
    test_client,
    mocker,
):
    monkeypatch.setenv("AUTHORIZED_LAB_MODE", "true")
    scan_worker = mocker.patch("app.run_assessment_async")

    response = test_client.post(
        "/api/assessments",
        json={"target": "127.0.0.1", "authorized_consent": True},
    )

    assert config.AUTHORIZED_LAB_MODE is False
    assert response.status_code == 403
    scan_worker.assert_not_called()
