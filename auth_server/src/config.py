from typing import Any

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="AUTH_SERVER_", env_file=".env", extra="ignore"
    )

    access_token_ttl_seconds: int = 3600
    auth_code_ttl_seconds: int = 600
    csrf_token_ttl_seconds: int = 600

    session_secret: str = "dev-session-secret-change-me"
    csrf_token_salt: str = "csrf-token"
    session_token_salt: str = "session-cookie"

    # Server URLs
    issuer: str = "http://localhost:8999"
    resource: str = "http://localhost:8990"

    # OAuth endpoints
    registration_endpoint: str = "/register"
    authorization_endpoint: str = "/authorize"
    jwks_endpoint: str = "/oauth/jwks"
    token_endpoint: str = "/token"

    # Scopes and resources
    scopes_supported: tuple[str, ...] = ("mcp.read", "mcp.write")
    # If not provided via env, default to tuple containing `resource`
    known_resources: tuple[str, ...] = ()

    def model_post_init(self, __context: Any) -> None:
        if not self.known_resources:
            object.__setattr__(self, "known_resources", (self.resource,))


settings = Settings()
