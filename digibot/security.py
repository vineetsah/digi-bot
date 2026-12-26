import base64
import hashlib
import hmac
import json
import secrets
import struct
import time

try:
    from cryptography.fernet import Fernet, InvalidToken
except ImportError:  # Install the cryptography requirement to enable tenant credential storage.
    Fernet = None
    InvalidToken = Exception

from .config import SECRET


def password_hash(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 240000).hex()
    return salt + "$" + digest


def password_ok(password, saved):
    try:
        salt, digest = saved.split("$", 1)
        candidate = password_hash(password, salt).split("$", 1)[1]
        return hmac.compare_digest(candidate, digest)
    except (ValueError, AttributeError):
        return False


def totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp_code(secret, at=None):
    at = int(at if at is not None else time.time())
    key = base64.b32decode(secret + "=" * ((8 - len(secret) % 8) % 8))
    counter = struct.pack(">Q", at // 30)
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[-1] & 15
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7fffffff
    return str(value % 1000000).zfill(6)


def verify_totp(secret, code):
    if not secret or not code:
        return False
    now = time.time()
    return any(hmac.compare_digest(totp_code(secret, now + shift * 30), str(code)) for shift in (-1, 0, 1))


def otp_uri(email, secret):
    label = "Digi Bot:" + email
    return "otpauth://totp/" + label.replace(" ", "%20") + "?secret=" + secret + "&issuer=Digi%20Bot&digits=6&period=30"


def seal(value):
    if not value:
        return ""
    if Fernet is None:
        raise RuntimeError("Install requirements.txt before saving integration credentials")
    key = base64.urlsafe_b64encode(hashlib.sha256(SECRET.encode()).digest())
    return Fernet(key).encrypt(value.encode()).decode()


def unseal(value):
    if not value:
        return ""
    if Fernet is None:
        return ""
    try:
        key = base64.urlsafe_b64encode(hashlib.sha256(SECRET.encode()).digest())
        return Fernet(key).decrypt(value.encode()).decode()
    except (ValueError, TypeError, InvalidToken):
        return ""


def sign_session(payload):
    body = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode().rstrip("=")
    sig = hmac.new(SECRET.encode(), body.encode(), hashlib.sha256).hexdigest()
    return body + "." + sig


def read_session(token):
    try:
        body, sig = token.split(".", 1)
        expected = hmac.new(SECRET.encode(), body.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        payload = json.loads(base64.urlsafe_b64decode(body + "=" * ((4 - len(body) % 4) % 4)))
        if payload.get("exp", 0) < time.time():
            return None
        return payload
    except Exception:
        return None
