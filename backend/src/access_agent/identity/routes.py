"""Same-origin BFF endpoints. Only opaque cookies cross the browser boundary."""

import json
import os
import re
from functools import cache
from pathlib import Path
from typing import Literal
from uuid import uuid4

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from sqlalchemy import create_engine
from sqlalchemy.exc import SQLAlchemyError

from access_agent.db.local import local_app_engine
from access_agent.identity.keycloak import (
    LOCAL_ISSUER,
    InvalidIdentity,
    KeycloakIdentity,
)
from access_agent.identity.oauth import (
    LOCAL_ORIGIN,
    BrowserOAuth,
    OAuthRejected,
    ProviderUnavailable,
)
from access_agent.identity.sessions import (
    LOGIN_AGE,
    SESSION_AGE,
    AuthenticatedSession,
    BrowserSessions,
    SessionInfo,
    SessionKeys,
    SessionRejected,
    WriteForbidden,
)

router = APIRouter()
SESSION_COOKIE = "__Host-access_session"
LOGIN_COOKIE = "__Host-access_login"
_HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}


def _local_env(filename: str, key: str) -> str:
    path = Path(__file__).resolve().parents[4] / ".local" / filename
    if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077:
        raise ValueError("Missing private local BFF configuration")
    value = dict(line.split("=", 1) for line in path.read_text().splitlines())[key]
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("Expected generated local BFF credential")
    return value


@cache
def _sessions() -> BrowserSessions:
    try:
        if os.environ.get("LATCH_LOCAL_BFF") == "1":
            oauth = BrowserOAuth(
                KeycloakIdentity(LOCAL_ISSUER, allow_local_http=True),
                LOCAL_ORIGIN,
                _local_env("keycloak.env", "KC_LAB_BFF_SECRET"),
            )
            key = bytes.fromhex(_local_env("sessions.env", "LATCH_SESSION_KEY"))
            return BrowserSessions(
                local_app_engine("latch_app"),
                oauth,
                SessionKeys("local", {"local": key}),
            )
        oauth = BrowserOAuth(
            KeycloakIdentity(os.environ["LATCH_OIDC_ISSUER"]),
            os.environ["LATCH_BFF_ORIGIN"],
            os.environ["LATCH_BFF_CLIENT_SECRET"],
        )
        keys = SessionKeys(
            os.environ["LATCH_SESSION_ACTIVE_KEY"],
            {
                name: bytes.fromhex(value)
                for name, value in json.loads(os.environ["LATCH_SESSION_KEYS"]).items()
            },
        )
        engine = create_engine(
            os.environ["LATCH_BFF_DATABASE_URL"],
            hide_parameters=True,
            connect_args={"connect_timeout": 3, "options": "-c statement_timeout=3000"},
            pool_timeout=3,
        )
        if engine.dialect.name != "postgresql":
            raise ValueError("Expected the BFF PostgreSQL database")
        return BrowserSessions(engine, oauth, keys)
    except (
        KeyError,
        ValueError,
        AttributeError,
        TypeError,
        OSError,
        RuntimeError,
        SQLAlchemyError,
    ):
        raise ProviderUnavailable("BFF configuration unavailable") from None


def authenticate_browser(
    request: Request, *, write: bool = False
) -> tuple[BrowserSessions, AuthenticatedSession]:
    handle = request.cookies.get(SESSION_COOKIE)
    if not handle:
        raise SessionRejected("Session required")
    sessions = _sessions()
    authenticated = sessions.authenticate(handle)
    if write:
        sessions.validate_write(
            authenticated,
            request.headers.getlist("origin"),
            request.headers.getlist("x-csrf-token"),
        )
    return sessions, authenticated


def _error(status: Literal[400, 401, 403, 503]) -> JSONResponse:
    code, message = {
        400: ("invalid_login", "Login could not be completed. Start a new login."),
        401: ("authentication_required", "Sign in to continue."),
        403: ("write_forbidden", "Request could not be authorized."),
        503: (
            "authentication_unavailable",
            "Authentication is temporarily unavailable.",
        ),
    }[status]
    return JSONResponse(
        status_code=status,
        headers=_HEADERS,
        content={
            "error": {"code": code, "message": message, "correlation_id": str(uuid4())}
        },
    )


def _cookie(response: Response, name: str, value: str, age: int) -> None:
    response.set_cookie(
        name, value, max_age=age, path="/", secure=True, httponly=True, samesite="lax"
    )


@router.get("/auth/login")
def login(request: Request) -> Response:
    try:
        location, handle = _sessions().begin(request.query_params.get("return_to", "/"))
    except (InvalidIdentity, ProviderUnavailable, SQLAlchemyError):
        return _error(503)
    response = RedirectResponse(location, status_code=303, headers=_HEADERS)
    _cookie(response, LOGIN_COOKIE, handle, int(LOGIN_AGE.total_seconds()))
    return response


@router.get("/auth/callback")
def callback(request: Request) -> Response:
    query = request.query_params
    if (
        any(len(query.getlist(name)) != 1 for name in ("code", "state", "iss"))
        or "error" in query
    ):
        return _error(400)
    try:
        location, handle = _sessions().complete(
            handle=request.cookies.get(LOGIN_COOKIE, ""),
            code=query["code"],
            state=query["state"],
            issuer=query["iss"],
            prior=request.cookies.get(SESSION_COOKIE, ""),
        )
    except (SessionRejected, InvalidIdentity, OAuthRejected):
        return _error(400)
    except (ProviderUnavailable, SQLAlchemyError):
        return _error(503)
    response = RedirectResponse(location, status_code=303, headers=_HEADERS)
    _cookie(response, LOGIN_COOKIE, "", 0)
    _cookie(response, SESSION_COOKIE, handle, int(SESSION_AGE.total_seconds()))
    return response


@router.get("/api/v1/session", response_model=SessionInfo)
def current(request: Request) -> Response:
    handle = request.cookies.get(SESSION_COOKIE)
    if not handle:
        return _error(401)
    try:
        info = _sessions().current(handle)
    except SessionRejected:
        return _error(401)
    except (ProviderUnavailable, SQLAlchemyError):
        return _error(503)
    return JSONResponse(info.model_dump(mode="json"), headers=_HEADERS)


@router.post("/auth/logout", status_code=204)
def logout(request: Request) -> Response:
    handle = request.cookies.get(SESSION_COOKIE)
    if not handle:
        return _error(401)
    try:
        _sessions().logout(
            handle,
            origins=request.headers.getlist("origin"),
            csrf_tokens=request.headers.getlist("x-csrf-token"),
        )
    except SessionRejected:
        return _error(401)
    except WriteForbidden:
        return _error(403)
    except (ProviderUnavailable, SQLAlchemyError):
        return _error(503)
    response = Response(status_code=204, headers=_HEADERS)
    _cookie(response, SESSION_COOKIE, "", 0)
    _cookie(response, LOGIN_COOKIE, "", 0)
    return response
