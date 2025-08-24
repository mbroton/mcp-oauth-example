import base64
import hashlib
import re
import urllib.parse
from html import escape as html_escape
from typing import Annotated

from fastapi import FastAPI, Form, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from .api_utils import oauth_error_redirect, oauth_token_error
from .config import settings
from .html_templates import consent_page_template, login_page_template
from .keys import key_manager
from .schemas import (
    ClientRegistrationRequest,
    ClientRegistrationResponse,
    JWKSResponse,
    OAuthAuthorizationServerMetadata,
)
from .security import (
    generate_csrf_token,
    make_session_token,
    parse_session_token,
    validate_csrf_token,
)
from .storage import (
    CLIENTS,
    USERS,
    consume_authorization_code,
    create_authorization_code,
    grant_consent,
    has_consent,
    register_client,
)
from .tokens import issue_access_token

app = FastAPI(title="MCP OAuth 2.1 Authorization Server", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

RE_PKCE_VERIFIER = re.compile(r"[A-Za-z0-9\-._~]{43,128}")


@app.get("/.well-known/oauth-authorization-server")
def auth_server_metadata():
    return OAuthAuthorizationServerMetadata(
        issuer=settings.issuer,
        authorization_endpoint=f"{settings.issuer}{settings.authorization_endpoint}",
        token_endpoint=f"{settings.issuer}{settings.token_endpoint}",
        jwks_uri=f"{settings.issuer}{settings.jwks_endpoint}",
        registration_endpoint=f"{settings.issuer}{settings.registration_endpoint}",
        response_types_supported=["code"],
        grant_types_supported=["authorization_code"],
        scopes_supported=list(settings.scopes_supported),
        code_challenge_methods_supported=["S256"],
        token_endpoint_auth_methods_supported=[
            "none",
            "client_secret_basic",
            "client_secret_post",
        ],
    )


@app.post(
    settings.registration_endpoint,
    response_model=ClientRegistrationResponse,
    response_model_exclude_none=True,
)
async def register_client_endpoint(req: ClientRegistrationRequest):
    client = register_client(
        redirect_uris=[str(u) for u in req.redirect_uris],
        token_endpoint_auth_method=req.token_endpoint_auth_method or "none",
        client_name=req.client_name,
    )
    return ClientRegistrationResponse(
        client_id=client.client_id,
        client_secret=client.client_secret,
        redirect_uris=[u for u in req.redirect_uris],
        token_endpoint_auth_method=client.token_endpoint_auth_method,
        client_name=client.client_name,
    )


@app.get(settings.jwks_endpoint, response_model=JWKSResponse)
def jwks():
    return key_manager.get_public_jwks()


@app.get("/login")
def login_page(redirect_to: str | None = None):
    redirect_to = redirect_to or ""
    html = login_page_template.format(redirect_to=html_escape(redirect_to, quote=True))
    return HTMLResponse(html)


@app.post("/login")
def login(
    username: str = Form(..., min_length=1),
    password: str = Form(..., min_length=1),
    redirect_to: str | None = Form(None),
):
    print(redirect_to)
    if USERS.get(username) != password:
        raise HTTPException(status_code=401, detail="invalid credentials")

    resp = RedirectResponse(url=redirect_to or "/", status_code=302)
    session_token = make_session_token(username)
    resp.set_cookie(
        "session", session_token, httponly=True, secure=True, samesite="lax"
    )
    return resp


@app.get(settings.authorization_endpoint)
async def authorize(
    request: Request,
    response_type: str,
    client_id: Annotated[str, Query(min_length=1)],
    redirect_uri: Annotated[str, Query(min_length=1)],
    code_challenge: Annotated[str, Query(min_length=1)],
    code_challenge_method: str,
    resource: Annotated[str, Query(min_length=1)],
    scope: str | None = None,
    state: str | None = None,
):
    client = CLIENTS.get(client_id)
    if client is None:
        raise HTTPException(status_code=400, detail="unknown client_id")
    if redirect_uri not in client.redirect_uris:
        raise HTTPException(status_code=400, detail="invalid redirect_uri")

    # At this point client_id is known, so in case of error we can redirect to
    # redirect_uri with error in query params.

    if response_type != "code":
        return oauth_error_redirect(
            redirect_uri, error="unsupported_response_type", state=state
        )
    if code_challenge_method != "S256":
        return oauth_error_redirect(redirect_uri, error="invalid_request", state=state)

    resource_match = next(
        (
            kr
            for kr in settings.known_resources
            if resource.rstrip("/") == kr.rstrip("/")
        ),
        None,
    )
    if not resource_match:
        return oauth_error_redirect(redirect_uri, error="invalid_target", state=state)

    session_cookie = request.cookies.get("session")
    session_data = parse_session_token(session_cookie) if session_cookie else None
    username = session_data["u"] if session_data else None
    sid = session_data["sid"] if session_data else None
    if not username or not sid:
        return RedirectResponse(
            url=f"/login?redirect_to={urllib.parse.quote(str(request.url))}",
            status_code=302,
        )

    # If user has already granted consent for requested scopes to this client+resource,
    # skip consent
    scope = scope or ""
    requested_scopes = scope.split()
    if not set(requested_scopes).issubset(settings.scopes_supported):
        return oauth_error_redirect(redirect_uri, error="invalid_scope", state=state)

    if has_consent(
        user_id=username,
        client_id=client_id,
        resource=resource,
        scopes=requested_scopes,
    ):
        code = create_authorization_code(
            client_id=client_id,
            user_id=username,
            scope=scope,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            resource=resource,
            ttl_seconds=settings.auth_code_ttl_seconds,
        )
        url = f"{redirect_uri}?code={urllib.parse.quote(code.code)}"
        if state:
            url += f"&state={urllib.parse.quote(state)}"
        return RedirectResponse(url=url, status_code=302)

    html = consent_page_template.format(
        authorization_endpoint=settings.authorization_endpoint,
        username=username,
        scopes=scope,
        client_id=client_id,
        redirect_uri=redirect_uri,
        state=state or "",
        code_challenge=code_challenge,
        code_challenge_method=str(code_challenge_method),
        resource=resource,
        csrf_token=generate_csrf_token(sid),
    )
    return HTMLResponse(html)


@app.post(settings.authorization_endpoint)
async def authorize_post(
    request: Request,
    action: str = Form(...),
    client_id: str = Form(...),
    redirect_uri: str = Form(...),
    scope: str = Form(""),
    state: str | None = Form(None),
    code_challenge: str = Form(...),
    code_challenge_method: str = Form(...),
    resource: str = Form(...),
    csrf_token: str = Form(...),
):
    session_cookie = request.cookies.get("session")
    session_data = parse_session_token(session_cookie) if session_cookie else None
    username = session_data["u"] if session_data else None
    sid = session_data["sid"] if session_data else None
    if not username or not sid:
        return oauth_error_redirect(redirect_uri, error="access_denied", state=state)

    if not validate_csrf_token(csrf_token, sid, settings.csrf_token_ttl_seconds):
        raise HTTPException(400, detail="invalid_request")

    client = CLIENTS.get(client_id)
    if client is None or redirect_uri not in client.redirect_uris:
        raise HTTPException(400, detail="invalid_request")

    if action != "approve":
        return oauth_error_redirect(redirect_uri, error="access_denied", state=state)

    if not set([s for s in scope.split() if s]).issubset(settings.scopes_supported):
        return oauth_error_redirect(redirect_uri, error="invalid_scope", state=state)

    if not any(
        resource.rstrip("/") == kr.rstrip("/") for kr in settings.known_resources
    ):
        return oauth_error_redirect(redirect_uri, error="invalid_target", state=state)

    if code_challenge_method != "S256":
        return oauth_error_redirect(redirect_uri, error="invalid_request", state=state)

    granted_scopes_list = [s for s in scope.split() if s]
    if granted_scopes_list:
        grant_consent(
            user_id=username,
            client_id=client_id,
            resource=resource,
            scopes=granted_scopes_list,
        )

    code = create_authorization_code(
        client_id=client_id,
        user_id=username,
        scope=scope,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
        resource=resource,
        ttl_seconds=settings.auth_code_ttl_seconds,
    )

    url = f"{redirect_uri}?code={urllib.parse.quote(code.code)}"
    if state:
        url += f"&state={urllib.parse.quote(state)}"
    return RedirectResponse(url=url, status_code=302)


@app.post(settings.token_endpoint)
async def token(
    request: Request,
    grant_type: str = Form(...),
    code: str = Form(...),
    redirect_uri: str | None = Form(None),
    client_id: str | None = Form(None),
    client_secret: str | None = Form(None),
    code_verifier: str = Form(...),
    resource: str = Form(...),
):
    if grant_type != "authorization_code":
        return oauth_token_error("unsupported_grant_type")

    auth_header = request.headers.get("Authorization") or request.headers.get(
        "authorization"
    )
    basic_id: str | None = None
    basic_secret: str | None = None
    if auth_header and auth_header.startswith("Basic "):
        try:
            decoded = base64.b64decode(auth_header[len("Basic ") :]).decode("utf-8")
            basic_id, basic_secret = decoded.split(":", 1)
        except Exception:
            return oauth_token_error(
                "invalid_client", status=401, www_authenticate='Basic realm="token"'
            )

    resolved_client_id = basic_id or client_id or ""
    client = CLIENTS.get(resolved_client_id)
    if client is None:
        return oauth_token_error(
            "invalid_client", status=401, www_authenticate='Basic realm="token"'
        )

    method = client.token_endpoint_auth_method or "none"
    if method == "client_secret_basic":
        if not (basic_id and basic_secret) or client.client_secret != basic_secret:
            return oauth_token_error(
                "invalid_client", status=401, www_authenticate='Basic realm="token"'
            )
    elif method == "client_secret_post":
        if not client_secret or client.client_secret != client_secret:
            return oauth_token_error("invalid_client", status=401)
    else:
        if basic_id or basic_secret or client_secret:
            return oauth_token_error("invalid_client", status=401)

    auth_code = consume_authorization_code(code)
    if auth_code is None:
        return oauth_token_error("invalid_grant")
    if auth_code.client_id != client.client_id:
        return oauth_token_error("invalid_grant")
    if redirect_uri != auth_code.redirect_uri:
        return oauth_token_error("invalid_grant")
    if resource != auth_code.resource:
        return oauth_token_error("invalid_target")

    if not RE_PKCE_VERIFIER.fullmatch(code_verifier):
        return oauth_token_error("invalid_request", description="invalid code_verifier")
    s256 = hashlib.sha256(code_verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(s256).rstrip(b"=").decode("ascii")
    if (
        auth_code.code_challenge_method != "S256"
        or challenge != auth_code.code_challenge
    ):
        return oauth_token_error("invalid_grant")

    token_response = issue_access_token(
        subject=auth_code.user_id,
        client_id=auth_code.client_id,
        scope=auth_code.scope,
        audience=auth_code.resource,
    )
    resp = JSONResponse(token_response, status_code=200)
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Pragma"] = "no-cache"

    return resp


@app.get("/")
def root():
    return {"status": "ok", "issuer": settings.issuer}
