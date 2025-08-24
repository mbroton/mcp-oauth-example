from typing import Any, Literal

from pydantic import BaseModel, Field, HttpUrl

AuthMethodType = Literal["none", "client_secret_basic", "client_secret_post"]
CodeChallengeMethodType = Literal["S256"]


class AuthorizationRequest(BaseModel):
    response_type: str
    client_id: str
    redirect_uri: str | None = None
    scope: str | None = None
    state: str | None = None
    code_challenge: str
    code_challenge_method: str
    resource: str


class TokenRequest(BaseModel):
    grant_type: str
    code: str
    redirect_uri: str | None = None
    client_id: str | None = None
    code_verifier: str
    resource: str


class ClientRegistrationRequest(BaseModel):
    redirect_uris: list[HttpUrl]
    token_endpoint_auth_method: AuthMethodType = Field(default="none")
    client_name: str | None = None


class ClientRegistrationResponse(BaseModel):
    client_id: str
    client_secret: str | None = None
    redirect_uris: list[HttpUrl]
    token_endpoint_auth_method: str
    client_name: str | None = None


class OAuthAuthorizationServerMetadata(BaseModel):
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    registration_endpoint: str
    response_types_supported: list[str]
    grant_types_supported: list[str]
    scopes_supported: list[str]
    code_challenge_methods_supported: list[str]
    token_endpoint_auth_methods_supported: list[str]


class JWKSResponse(BaseModel):
    keys: list[dict[str, Any]]
