"""
sample_code/secure.py
A well-written, security-conscious Python snippet used to demo LOW risk.
"""

import os
import secrets
import hashlib
import logging
from typing import Optional

logger = logging.getLogger(__name__)


def load_config() -> dict:
    """Load sensitive values from environment — never hard-code them."""
    return {
        "db_password": os.environ.get("DB_PASSWORD"),
        "api_key":     os.environ.get("API_KEY"),
    }


def hash_password(password: str) -> str:
    """Use bcrypt-style (here SHA-256 + salt) rather than MD5/SHA-1."""
    salt = secrets.token_hex(16)
    digest = hashlib.sha256((salt + password).encode()).hexdigest()
    return f"{salt}:{digest}"


def get_user(conn, username: str) -> Optional[list]:
    """Parameterised query — immune to SQL injection."""
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE name = ?", (username,))
    return cursor.fetchall()


def generate_token(length: int = 32) -> str:
    """Cryptographically secure token generation."""
    return secrets.token_urlsafe(length)


def process_request(data: bytes) -> dict:
    """Validate input rather than deserialising arbitrary bytes."""
    if not isinstance(data, bytes):
        raise TypeError("Expected bytes")
    if len(data) > 1_000_000:
        raise ValueError("Payload too large")
    import json
    return json.loads(data.decode("utf-8"))


def simple_check(value: int) -> bool:
    """Simple, low-complexity logic — easy to audit."""
    return value > 0
