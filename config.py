"""Central configuration module for the Web VAPT Framework.

Provides centralized management for application settings, network timeouts,
risk engine weights, database paths, and directory locations.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict
from urllib.parse import urlparse

# Automatically load environment variables from .env file if available
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# Base Directory of the Project
BASE_DIR = Path(__file__).resolve().parent


def _ensure_dir(path: Path) -> Path:
    """Ensure a directory exists and return the Path object."""
    path.mkdir(parents=True, exist_ok=True)
    return path


def _resolve_database_path() -> Path:
    """Resolve the SQLite database file path from DATABASE_URL or legacy config."""
    db_url = os.getenv("DATABASE_URL", "sqlite:///database/webvapt.db").strip()
    if db_url.startswith("sqlite:///"):
        rel_or_abs = db_url.replace("sqlite:///", "", 1)
        target = Path(rel_or_abs)
        return target if target.is_absolute() else (BASE_DIR / target)
    if os.getenv("DATABASE_PATH"):
        legacy_path = Path(os.getenv("DATABASE_PATH"))
        return legacy_path if legacy_path.is_absolute() else (BASE_DIR / legacy_path)
    return BASE_DIR / "database" / "webvapt.db"


@dataclass(frozen=True)
class Config:
    """Immutable application configuration dataclass."""

    # Project metadata
    PROJECT_NAME: str = "Web VAPT Framework"
    VERSION: str = "1.0.0"
    DESCRIPTION: str = "Automated Web Application Vulnerability Assessment & Penetration Testing Framework"

    # Filesystem Paths
    BASE_DIR: Path = BASE_DIR
    DATA_DIR: Path = field(default_factory=lambda: _ensure_dir(BASE_DIR / "database"))
    REPORTS_DIR: Path = field(default_factory=lambda: _ensure_dir(BASE_DIR / "reports"))
    LOGS_DIR: Path = field(default_factory=lambda: _ensure_dir(BASE_DIR / "logs"))
    TEMPLATES_DIR: Path = BASE_DIR / "templates"
    STATIC_DIR: Path = BASE_DIR / "static"

    # Database
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///database/webvapt.db")
    DATABASE_PATH: Path = field(default_factory=_resolve_database_path)

    # Security & Scope Controls
    AUTHORIZED_LAB_MODE: bool = os.getenv("AUTHORIZED_LAB_MODE", "false").lower() in ("true", "1", "yes")

    # Web Application
    FLASK_HOST: str = os.getenv("FLASK_HOST", "127.0.0.1")
    FLASK_PORT: int = int(os.getenv("FLASK_PORT", "5000"))
    FLASK_DEBUG: bool = os.getenv("FLASK_DEBUG", "False").lower() in ("true", "1", "yes")
    SECRET_KEY: str = os.getenv("SECRET_KEY", "dev-vapt-framework-secret-key-change-in-production")

    # Assessment & Network Timeouts (Seconds)
    REQUEST_TIMEOUT: int = int(os.getenv("REQUEST_TIMEOUT", os.getenv("DEFAULT_TIMEOUT", "15")))
    DEFAULT_TIMEOUT: int = int(os.getenv("REQUEST_TIMEOUT", os.getenv("DEFAULT_TIMEOUT", "15")))
    MAX_SCAN_DURATION: int = int(os.getenv("MAX_SCAN_DURATION", "60"))
    CONNECT_TIMEOUT: int = int(os.getenv("CONNECT_TIMEOUT", "5"))
    READ_TIMEOUT: int = int(os.getenv("READ_TIMEOUT", "15"))
    MAX_REDIRECTS: int = int(os.getenv("MAX_REDIRECTS", "5"))
    DEFAULT_USER_AGENT: str = os.getenv(
        "DEFAULT_USER_AGENT",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/122.0.0.0 Safari/537.36 WebVAPTSecurityScanner/1.0",
    )
    VERIFY_SSL: bool = os.getenv("VERIFY_SSL", "True").lower() in ("true", "1", "yes")

# Port Scanner Configuration (port sweeping is opt-in; disabled by default for safety)
    PORT_SCAN_ENABLED: bool = os.getenv("PORT_SCAN_ENABLED", "false").lower() in ("true", "1", "yes")
    DEFAULT_PORT_RANGE: str = os.getenv("DEFAULT_PORT_RANGE", "80,443,8080,8443")
    PORT_SCAN_TIMEOUT: int = int(os.getenv("PORT_SCAN_TIMEOUT", "30"))

    # Web Directory / Content Discovery Defaults
    DIRECTORY_SCAN_MAX_PATHS: int = int(os.getenv("DIRECTORY_SCAN_MAX_PATHS", "30"))
    DIRECTORY_SCAN_DELAY_MS: int = int(os.getenv("DIRECTORY_SCAN_DELAY_MS", "50"))

    # Logging
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO").upper()
    LOG_FILE: Path = field(default_factory=lambda: BASE_DIR / "logs" / "framework.log")

    # Risk Engine Scoring Weights
    RISK_WEIGHTS: Dict[str, float] = field(
        default_factory=lambda: {
            "CRITICAL": 10.0,
            "HIGH": 7.0,
            "MEDIUM": 4.0,
            "LOW": 1.0,
            "INFO": 0.0,
        }
    )

    # Severity Thresholds for Overall Posture Score
    SEVERITY_LEVELS: tuple = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


# Global configuration instance
config = Config()
