"""Every tunable is an environment variable with a safe default."""
from __future__ import annotations

import os
from pathlib import Path


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _float(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    try:
        return float(raw) if raw else default
    except ValueError:
        return default


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    try:
        return int(raw) if raw else default
    except ValueError:
        return default


DB_HOST = os.environ.get("GZ_DB_HOST", "db")
DB_PORT = _int("GZ_DB_PORT", 5432)
DB_NAME = os.environ.get("GZ_DB_NAME", "groundzero")
DB_USER = os.environ.get("GZ_DB_USER", "gz")
DB_READER = os.environ.get("GZ_DB_READER", "gz_reader")

DATA_DIR = Path(os.environ.get("GZ_DATA_DIR", "/app/data"))
RECORDINGS_DIR = Path(os.environ.get("GZ_RECORDINGS_DIR", str(DATA_DIR / "recordings")))
SOURCES_DIR = DATA_DIR / "sources"
FEED_DIR = Path(os.environ.get("GZ_FEED_DIR", "/feed"))

CYFLEET_URL = os.environ.get("GZ_CYFLEET_URL", "http://cyfleet:8100")
TOOLS_URL = os.environ.get("GZ_TOOLS_URL", "http://tools:8200/mcp")
PAGE_URL = os.environ.get("GZ_PAGE_URL", "http://page:8501")
GATEWAY_URL = os.environ.get("GZ_GATEWAY_URL", "http://litellm:4000")

OFFLINE = _bool("GZ_OFFLINE", False)
AUTONOMY = _bool("GZ_AUTONOMY", True)
BEAT_SECONDS = _float("GZ_BEAT_SECONDS", 30.0)
DAILY_BUDGET_USD = _float("GZ_DAILY_BUDGET_USD", 0.0)
PLANTED_CLAIM = _bool("GZ_PLANTED_CLAIM", True)
SPLUNK_ON = _bool("GZ_SPLUNK", True)

SPLUNK_HOST = os.environ.get("GZ_SPLUNK_HOST", "splunk")
SPLUNK_VERIFY = _bool("GZ_SPLUNK_VERIFY", False)

JUDGE_YES = _float("GZ_JUDGE_YES", 0.7)
JUDGE_NO = _float("GZ_JUDGE_NO", 0.3)
STAGE2_MIN = _float("GZ_STAGE2_MIN", 0.80)

KEY_DIR = Path(os.environ.get("GZ_KEY_MOUNT", "/key"))


def secret_present(name: str) -> bool:
    """True when a secret is set. Never returns or prints the value."""
    return bool(os.environ.get(name, "").strip())
