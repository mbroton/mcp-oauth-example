import secrets
from typing import Any

from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from .config import settings


def _serializer(salt: str) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(secret_key=settings.session_secret, salt=salt)


def make_session_token(username: str) -> str:
    payload = {"u": username, "sid": secrets.token_urlsafe(16)}
    s = _serializer(getattr(settings, "session_token_salt", "session-cookie"))
    return s.dumps(payload)


def parse_session_token(
    token: str, max_age: int | None = None
) -> dict[str, Any] | None:
    s = _serializer(getattr(settings, "session_token_salt", "session-cookie"))
    try:
        data = s.loads(token, max_age=max_age) if max_age else s.loads(token)
        if not isinstance(data, dict) or "u" not in data or "sid" not in data:
            return None
        return data
    except (BadSignature, SignatureExpired):
        return None


def generate_csrf_token(subject: str) -> str:
    payload = {"sub": subject, "nonce": secrets.token_urlsafe(16)}
    s = _serializer(getattr(settings, "csrf_token_salt", "csrf-token"))
    return s.dumps(payload)


def validate_csrf_token(token: str, subject: str, max_age: int) -> bool:
    s = _serializer(getattr(settings, "csrf_token_salt", "csrf-token"))
    try:
        data = s.loads(token, max_age=max_age)
    except (BadSignature, SignatureExpired):
        return False
    if not isinstance(data, dict):
        return False
    return data.get("sub") == subject
