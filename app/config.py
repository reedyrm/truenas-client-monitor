import os


def _env(name, default=None):
    value = os.environ.get(name)
    return value if value not in (None, "") else default


def _bool(name, default):
    return str(_env(name, default)).lower() in ("1", "true", "yes", "on")


TRUENAS_URL = _env("TRUENAS_URL", "wss://127.0.0.1/api/current")
TRUENAS_API_KEY = _env("TRUENAS_API_KEY")
TRUENAS_VERIFY_TLS = _bool("TRUENAS_VERIFY_TLS", "false")

COLLECTOR = _env("COLLECTOR", "auto")
POLL_INTERVAL = int(_env("POLL_INTERVAL", "10"))
CONTEXT_INTERVAL = int(_env("CONTEXT_INTERVAL", "30"))
RETENTION_DAYS = int(_env("RETENTION_DAYS", "30"))

DB_PATH = _env("DB_PATH", "/data/monitor.db")
PORT = int(_env("PORT", "8095"))
DASHBOARD_USER = _env("DASHBOARD_USER", "admin")
DASHBOARD_PASSWORD = _env("DASHBOARD_PASSWORD")

DEMO = _bool("DEMO", "false")
