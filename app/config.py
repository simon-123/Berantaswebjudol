from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = Path(os.getenv("SCANNER_DB_PATH", str(DATA_DIR / "scanner.db")))

DEFAULT_TIMEOUT_SECONDS = float(os.getenv("SCANNER_TIMEOUT", "12.0"))
DEFAULT_CONCURRENCY = int(os.getenv("SCANNER_CONCURRENCY", "8"))
MAX_REDIRECT_HOPS = int(os.getenv("SCANNER_MAX_REDIRECTS", "8"))
MAX_BODY_BYTES = int(os.getenv("SCANNER_MAX_BODY_BYTES", str(1024 * 1024)))  # 1 MB

DESKTOP_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)
GOOGLEBOT_UA = (
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
)
MOBILE_UA = (
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Mobile Safari/537.36"
)
