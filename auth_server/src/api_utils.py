import urllib.parse

from fastapi.responses import JSONResponse, RedirectResponse


def oauth_token_error(
    error: str,
    *,
    description: str | None = None,
    uri: str | None = None,
    status: int = 400,
    www_authenticate: str | None = None,
) -> JSONResponse:
    body = {"error": error}
    if description:
        body["error_description"] = description
    if uri:
        body["error_uri"] = uri

    resp = JSONResponse(body, status_code=status)

    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Pragma"] = "no-cache"
    if www_authenticate:
        resp.headers["WWW-Authenticate"] = www_authenticate

    return resp


def oauth_error_redirect(
    redirect_uri: str,
    *,
    error: str,
    state: str | None = None,
    description: str | None = None,
    iss: str | None = None,
) -> RedirectResponse:
    params = {"error": error}
    if state is not None:
        params["state"] = state
    if description:
        params["error_description"] = description
    if iss:
        params["iss"] = iss

    sep = "&" if ("?" in redirect_uri) else "?"
    query_string = urllib.parse.urlencode(params)

    return RedirectResponse(url=f"{redirect_uri}{sep}{query_string}", status_code=302)
