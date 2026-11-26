import hashlib
import hmac
import os
import time
from collections import defaultdict, deque

import jwt


def hash_password(pw: str, iterations=200_000) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"


def verify_password(pw: str, stored: str) -> bool:
    try:
        _, it, salt, dk = stored.split("$")
        calc = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), int(it))
        return hmac.compare_digest(calc.hex(), dk)
    except Exception:
        return False


def make_token(username, role, secret, hours=8) -> str:
    return jwt.encode({"sub": username, "role": role, "exp": int(time.time()) + hours * 3600}, secret, algorithm="HS256")


def decode_token(token, secret) -> dict:
    return jwt.decode(token, secret, algorithms=["HS256"])


class LoginThrottle:
    """Lock a username+client pair out after N failures inside a window (basic brute-force defence)."""
    def __init__(self, limit=5, window=300):
        self.limit, self.window, self.fails = limit, window, defaultdict(deque)

    def blocked(self, key) -> bool:
        dq = self.fails[key]
        while dq and time.time() - dq[0] > self.window: dq.popleft()
        return len(dq) >= self.limit

    def fail(self, key): self.fails[key].append(time.time())
    def reset(self, key): self.fails.pop(key, None)
