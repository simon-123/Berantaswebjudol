from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import string
import time

from app.config import DATA_DIR

SECRET_FILE = DATA_DIR / ".session_secret"
SESSION_COOKIE_NAME = "gw_session"
SESSION_TTL_SECONDS = 60 * 60 * 24 * 7  # 7 days

TEAM_DEFINITIONS = (
    ("simon", "Simon", "leader", "GW_PASS_SIMON"),
    ("rizky", "Rizky", "member", "GW_PASS_RIZKY"),
    ("pakmail", "Pak Mail", "member", "GW_PASS_PAKMAIL"),
    ("faez", "Faez", "member", "GW_PASS_FAEZ"),
)


def _generate_random_password(length: int = 16) -> str:
    alphabet = string.ascii_letters + string.digits + "@!#$%&*"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def get_initial_team_accounts() -> tuple[tuple[str, str, str, str], ...]:
    """Load initial team accounts from environment variables or generate secure random passwords."""
    accounts = []
    for username, display_name, role, env_key in TEAM_DEFINITIONS:
        pw = os.getenv(env_key) or _generate_random_password(16)
        accounts.append((username, display_name, role, pw))
    return tuple(accounts)


def get_session_secret() -> bytes:
    env_secret = os.getenv("GW_SESSION_SECRET")
    if env_secret:
        return env_secret.encode("utf-8")
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if SECRET_FILE.exists():
        return SECRET_FILE.read_bytes().strip()
    secret = secrets.token_hex(32).encode("utf-8")
    SECRET_FILE.write_bytes(secret)
    return secret


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt_bytes = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, 150_000)
    return f"pbkdf2_sha256${base64.b64encode(salt_bytes).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algo, salt_b64, dk_b64 = stored_hash.split("$", 2)
        if algo != "pbkdf2_sha256":
            return False
        salt_bytes = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, 150_000)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def create_session_token(username: str, display_name: str, role: str) -> str:
    payload = {
        "u": username,
        "d": display_name,
        "r": role,
        "exp": int(time.time()) + SESSION_TTL_SECONDS,
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(get_session_secret(), b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def verify_session_token(token: str | None) -> dict | None:
    if not token or "." not in token:
        return None
    try:
        b64, sig = token.rsplit(".", 1)
        expected_sig = hmac.new(
            get_session_secret(), b64.encode("ascii"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        padded = b64 + "=" * (-len(b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return {
            "username": payload["u"],
            "display_name": payload["d"],
            "role": payload["r"],
        }
    except Exception:
        return None
