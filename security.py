"""
Security utilities: scrypt password hashing, HMAC-SHA256 bearer tokens,
64-bit voter token generation, and raw input validation (no HTML double-escaping).
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from typing import Any, Dict, Optional


def get_secret_key() -> str:
    key = os.environ.get("BOTO_SECRET_KEY", "").strip()
    if not key:
        raise RuntimeError("BOTO_SECRET_KEY environment variable must be set before starting BOTO.")
    return key


def get_admin_key() -> str:
    key = os.environ.get("BOTO_ADMIN_KEY", "").strip()
    if not key:
        raise RuntimeError("BOTO_ADMIN_KEY environment variable must be set before starting BOTO.")
    return key


def clean_input(value: str, max_len: int = 500) -> str:
    """Strip control characters and enforce length without HTML-escaping on storage."""
    if not isinstance(value, str):
        return ""
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", value.strip())
    return cleaned[:max_len]


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt.encode("utf-8"), n=16384, r=8, p=1)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, expected_hex = stored_hash.split("$", 1)
        dk = hashlib.scrypt(password.encode("utf-8"), salt=salt.encode("utf-8"), n=16384, r=8, p=1)
        return hmac.compare_digest(dk.hex(), expected_hex)
    except Exception:
        return False


def hash_voter_token(raw_token: str) -> str:
    normalized = raw_token.strip().upper()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def generate_voter_token(tenant_code: str) -> str:
    """Generate a voter token with 64 bits of cryptographic randomness."""
    code = re.sub(r"[^A-Z0-9]", "", tenant_code.upper())[:6] or "BOTO"
    part1 = secrets.token_hex(4).upper()  # 32 bits
    part2 = secrets.token_hex(4).upper()  # 32 bits -> 64 bits total
    return f"BOTO-{code}-{part1}-{part2}"


def create_access_token(payload: Dict[str, Any], ttl_seconds: int = 3600 * 8) -> str:
    data = dict(payload)
    data["exp"] = int(time.time()) + ttl_seconds
    raw = json.dumps(data, separators=(",", ":"), sort_keys=True).encode("utf-8")
    sig = hmac.new(get_secret_key().encode("utf-8"), raw, hashlib.sha256).hexdigest()
    return f"{raw.hex()}.{sig}"


def verify_access_token(token: str) -> Optional[Dict[str, Any]]:
    try:
        raw_hex, sig = token.split(".", 1)
        raw = bytes.fromhex(raw_hex)
        expected_sig = hmac.new(get_secret_key().encode("utf-8"), raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        data = json.loads(raw.decode("utf-8"))
        if data.get("exp", 0) < time.time():
            return None
        return data
    except Exception:
        return None
