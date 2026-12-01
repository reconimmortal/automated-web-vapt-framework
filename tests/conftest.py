"""Pytest fixtures and configuration for Web VAPT Framework tests."""

from __future__ import annotations

import os
import tempfile
from dataclasses import fields
from pathlib import Path
from typing import Generator

import pytest

_TEST_CONFIG_ENV = {
    "DATABASE_URL": "sqlite:///database/webvapt.db",
    "DATABASE_PATH": "",
    "AUTHORIZED_LAB_MODE": "false",
    "FLASK_HOST": "127.0.0.1",
    "FLASK_PORT": "5000",
    "FLASK_DEBUG": "false",
    "SECRET_KEY": "pytest-only-secret-key",
    "REQUEST_TIMEOUT": "15",
    "DEFAULT_TIMEOUT": "15",
    "MAX_SCAN_DURATION": "900",
    "CONNECT_TIMEOUT": "5",
    "READ_TIMEOUT": "15",
    "MAX_REDIRECTS": "5",
    "DEFAULT_USER_AGENT": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/122.0.0.0 Safari/537.36 WebVAPTSecurityScanner/1.0"
    ),
    "VERIFY_SSL": "true",
    "PORT_SCAN_ENABLED": "false",
    "DEFAULT_PORT_RANGE": "80,443,8080,8443",
    "PORT_SCAN_TIMEOUT": "30",
    "DIRECTORY_SCAN_MAX_PATHS": "30",
    "DIRECTORY_SCAN_DELAY_MS": "50",
    "LOG_LEVEL": "INFO",
}
_TEST_PROCESS_ENV = {
    **_TEST_CONFIG_ENV,
    "PYTHON_DOTENV_DISABLED": "true",
    "USE_WAITRESS": "false",
    "HTTP_PROXY": "",
    "HTTPS_PROXY": "",
    "ALL_PROXY": "",
    "http_proxy": "",
    "https_proxy": "",
    "all_proxy": "",
    "NO_PROXY": "127.0.0.1,localhost,::1",
    "no_proxy": "127.0.0.1,localhost,::1",
}

# Config is constructed at import time, so sanitize shell and dotenv values before imports.
for _name in _TEST_PROCESS_ENV:
    os.environ.pop(_name, None)
os.environ.update(_TEST_PROCESS_ENV)

from config import Config, config
from app import create_app
from database.db import init_db
from modules.database_manager import DatabaseManager


@pytest.fixture(autouse=True)
def isolate_config_environment(monkeypatch: pytest.MonkeyPatch):
    """Give each test explicit, safe configuration independent of the invoking shell."""
    for name in _TEST_PROCESS_ENV:
        monkeypatch.delenv(name, raising=False)
    for name, value in _TEST_PROCESS_ENV.items():
        monkeypatch.setenv(name, value)

    original_config = {field.name: getattr(config, field.name) for field in fields(config)}
    test_config = Config()
    for field in fields(config):
        object.__setattr__(config, field.name, getattr(test_config, field.name))

    yield

    for name, value in original_config.items():
        object.__setattr__(config, name, value)


@pytest.fixture
def temp_db_path(tmp_path: Path) -> str:
    """Provide a path to a temporary SQLite database for testing."""
    db_file = tmp_path / "test_vapt.db"
    init_db(str(db_file))
    return str(db_file)


@pytest.fixture
def test_db_manager(temp_db_path: str) -> DatabaseManager:
    """Provide an isolated DatabaseManager instance backed by a temporary DB."""
    return DatabaseManager(db_path=temp_db_path)


@pytest.fixture
def test_client(temp_db_path: str):
    """Provide a Flask test client with an isolated temporary database."""
    app = create_app(
        test_config={
            "TESTING": True,
            "DATABASE_PATH": temp_db_path,
        }
    )
    with app.test_client() as client:
        yield client
    # After the test, point the shared db_manager singleton back at the default
    # database so no earlier temporary path is leaked into subsequent tests.
    DatabaseManager.clear_db_path_override()
