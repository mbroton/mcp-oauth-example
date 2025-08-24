import secrets
import time
from dataclasses import dataclass

from src.schemas import AuthMethodType, CodeChallengeMethodType


@dataclass
class Client:
    client_id: str
    redirect_uris: list[str]
    token_endpoint_auth_method: AuthMethodType
    client_secret: str | None = None
    client_name: str | None = None


@dataclass
class AuthorizationCode:
    code: str
    client_id: str
    user_id: str
    scope: str
    redirect_uri: str
    code_challenge: str
    code_challenge_method: CodeChallengeMethodType
    resource: str
    expires_at: int
    used: bool = False


USERS: dict[str, str] = {
    "alice": "password123",
    "bob": "hunter2",
}
CLIENTS: dict[str, Client] = {}
AUTH_CODES: dict[str, AuthorizationCode] = {}


def register_client(
    redirect_uris: list[str],
    token_endpoint_auth_method: AuthMethodType,
    client_name: str | None = None,
) -> Client:
    client_id = secrets.token_urlsafe(24)
    client_secret: str | None = None
    if token_endpoint_auth_method in ("client_secret_basic", "client_secret_post"):
        client_secret = secrets.token_urlsafe(32)
    client = Client(
        client_id=client_id,
        redirect_uris=redirect_uris,
        token_endpoint_auth_method=token_endpoint_auth_method,
        client_secret=client_secret,
        client_name=client_name,
    )
    CLIENTS[client_id] = client
    return client


def create_authorization_code(
    client_id: str,
    user_id: str,
    scope: str,
    redirect_uri: str,
    code_challenge: str,
    code_challenge_method: CodeChallengeMethodType,
    resource: str,
    ttl_seconds: int,
) -> AuthorizationCode:
    code = secrets.token_urlsafe(32)
    record = AuthorizationCode(
        code=code,
        client_id=client_id,
        user_id=user_id,
        scope=scope,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
        resource=resource,
        expires_at=int(time.time()) + ttl_seconds,
    )
    AUTH_CODES[code] = record
    return record


def consume_authorization_code(code: str) -> AuthorizationCode | None:
    rec = AUTH_CODES.get(code)
    if rec is None:
        return None
    if rec.used:
        return None
    if rec.expires_at < int(time.time()):
        return None
    rec.used = True
    return rec


_CONSENTS: dict[tuple[str, str, str], set[str]] = {}


def grant_consent(
    *, user_id: str, client_id: str, resource: str, scopes: list[str]
) -> None:
    key = (user_id, client_id, resource)
    existing = _CONSENTS.get(key, set())
    existing.update(s.strip() for s in scopes if s.strip())
    _CONSENTS[key] = existing


def has_consent(
    *, user_id: str, client_id: str, resource: str, scopes: list[str]
) -> bool:
    key = (user_id, client_id, resource)
    granted = _CONSENTS.get(key, set())
    requested = {s.strip() for s in scopes if s.strip()}
    return requested.issubset(granted)


def get_granted_scopes(*, user_id: str, client_id: str, resource: str) -> list[str]:
    key = (user_id, client_id, resource)
    return sorted(_CONSENTS.get(key, set()))
