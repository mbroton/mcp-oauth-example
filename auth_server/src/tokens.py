import time
from typing import Any, Dict

from jwcrypto import jwt

from .config import settings
from .keys import key_manager


def issue_access_token(
    *, subject: str, client_id: str, scope: str, audience: str
) -> Dict[str, Any]:
    private_key = key_manager.get_active_private_key()
    now = int(time.time())
    kid = key_manager.get_active_kid()

    claims = {
        "iss": settings.issuer,
        "sub": subject,
        "aud": audience,
        "iat": now,
        "exp": now + settings.access_token_ttl_seconds,
        "scope": scope,
        "client_id": client_id,
        # RFC 9068 recommendation style for JWT access tokens fields; simplified
        "typ": "at+jwt",
    }

    token = jwt.JWT(header={"alg": "RS256", "kid": kid, "typ": "JWT"}, claims=claims)
    token.make_signed_token(private_key)
    compact = token.serialize()
    return {
        "access_token": compact,
        "token_type": "Bearer",
        "expires_in": settings.access_token_ttl_seconds,
        "scope": scope,
    }
