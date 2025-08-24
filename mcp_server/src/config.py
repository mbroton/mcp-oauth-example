from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    authorization_server_url: str = "http://localhost:8999"
    resource_server_url: str = "http://localhost:8990"

    jwks_endpoint: str = "/oauth/jwks"
    required_scopes: tuple[str, ...] = ("mcp.read", "mcp.write")


settings = Settings()  # type: ignore
