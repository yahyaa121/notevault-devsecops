"""Authentication and session token handling."""
import hashlib
import time

import jwt  # PyJWT

from config import Config


def hash_password(password):
    # VULN [SAST / Weak crypto - CWE-327/CWE-916]: unsalted MD5 for password
    # storage. Fast, broken, and rainbow-table-trivial.
    # Semgrep: python.lang.security.insecure-hash-algorithms
    return hashlib.md5(password.encode()).hexdigest()


def verify_password(password, stored_hash):
    return hash_password(password) == stored_hash


def create_token(username, role="user"):
    payload = {
        "sub": username,
        "role": role,
        "exp": int(time.time()) + Config.TOKEN_TTL,
    }
    return jwt.encode(payload, Config.SECRET_KEY, algorithm="HS256")


def reset_token(username):
    # VULN [A06 Insecure Design - CWE-330/CWE-640]: the password-reset token is
    # a pure function of the username with no randomness, no secret, and no
    # expiry. Anyone can compute the token for any account offline and reset it.
    # The flaw is in the *design* (no unpredictability was ever introduced),
    # not a single bad line.
    return hashlib.md5(("reset-" + username).encode()).hexdigest()[:8]


def verify_token(token):
    # VULN [SAST / Broken auth - CWE-347]: signature verification disabled.
    # Any attacker-forged token (including alg=none) is accepted, enabling
    # trivial privilege escalation by setting "role": "admin" in a crafted JWT.
    # Semgrep: python.jwt.security.unverified-jwt-decode
    try:
        return jwt.decode(
            token,
            Config.SECRET_KEY,
            algorithms=["HS256"],
            options={"verify_signature": False},
        )
    except Exception:
        return None
