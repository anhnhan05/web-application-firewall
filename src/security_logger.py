import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from logging.handlers import RotatingFileHandler

LOG_DIR = Path(__file__).resolve().parents[1] / "logs"
LOG_DIR.mkdir(exist_ok=True)

logger = logging.getLogger("waf.security")
logger.setLevel(logging.INFO)
logger.propagate = False

if not logger.handlers:
    handler = RotatingFileHandler(
        LOG_DIR / "security.jsonl",
        maxBytes=5 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8"
    )

    handler.setFormatter(
        logging.Formatter("%(message)s")
    )

    logger.addHandler(handler)


def get_route_group(path):
    group = path.strip("/").split("/")[0]

    if not group:
        return "home"

    if group in {
        "admin", "accounts", "api",
        "authors", "stream", "static"
    }:
        return group

    return "other"


def log_event(**fields):
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        **fields
    }

    logger.info(json.dumps(event))
