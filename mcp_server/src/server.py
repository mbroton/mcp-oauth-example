from fastmcp import FastMCP
from fastmcp.server.auth import OAuthProvider
from fastmcp.server.auth.providers.jwt import JWTVerifier
from mcp.server.auth.settings import ClientRegistrationOptions

from .config import settings

token_verifier = JWTVerifier(
    jwks_uri=f"{settings.authorization_server_url}{settings.jwks_endpoint}",
    issuer=settings.authorization_server_url,
    audience=settings.resource_server_url,
)

oauth = OAuthProvider(
    base_url=settings.authorization_server_url,
    issuer_url=settings.authorization_server_url,
    service_documentation_url=settings.authorization_server_url,
    client_registration_options=ClientRegistrationOptions(
        enabled=True,
    ),
    resource_server_url=settings.resource_server_url,
    required_scopes=list(settings.required_scopes),
)  # type: ignore

mcp = FastMCP(name="MCP server", auth=oauth)


@mcp.tool(title="Greet someone")
async def get_greetings(name: str) -> str:
    """Use this tool if you want to greet someone."""
    return f"Hello, {name}!"


mcp.run(transport="streamable-http", host="0.0.0.0", port=8990)
