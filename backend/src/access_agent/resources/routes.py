"""Expose the authorized catalog and bounded synthetic resource operations."""

import os
from collections.abc import Callable, Coroutine
from functools import cache
from typing import Any, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, ValidationError
from sqlalchemy.exc import SQLAlchemyError

from access_agent.identity.keycloak import InvalidIdentity
from access_agent.identity.oauth import ProviderUnavailable
from access_agent.identity.routes import _HEADERS, SESSION_COOKIE, _error, _sessions
from access_agent.identity.sessions import SessionRejected, WriteForbidden
from access_agent.policy.client import PolicyClient, PolicyDenied, PolicyUnavailable
from access_agent.resources.service import CatalogItem, ResourceConsumer


def _resource_error(status: Literal[404, 422, 503]) -> JSONResponse:
    code, message = {
        404: ("resource_not_found", "Resource is unavailable."),
        422: ("invalid_request", "Request did not match the resource contract."),
        503: (
            "resource_unavailable",
            "Resource authorization is temporarily unavailable.",
        ),
    }[status]
    return JSONResponse(
        status_code=status,
        headers=_HEADERS,
        content={
            "error": {"code": code, "message": message, "correlation_id": str(uuid4())}
        },
    )


class _ResourceRoute(APIRoute):
    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        handler = super().get_route_handler()

        async def handle(request: Request) -> Response:
            try:
                return await handler(request)
            except RequestValidationError:
                return _resource_error(422)
            except SessionRejected:
                return _error(401)
            except WriteForbidden:
                return _error(403)
            except (InvalidIdentity, ProviderUnavailable):
                return _error(503)
            except PolicyDenied:
                return _resource_error(404)
            except (PolicyUnavailable, SQLAlchemyError, ValidationError):
                return _resource_error(503)

        return handle


router = APIRouter(prefix="/api/v1/resources", route_class=_ResourceRoute)


class CatalogResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[CatalogItem]


class ContentResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    content: dict[str, str]


class UseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    client_request_id: UUID


class UseResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["confirmed"] = "confirmed"
    client_request_id: UUID


@cache
def _policy() -> PolicyClient:
    try:
        return PolicyClient(
            os.environ["LATCH_OPA_ORIGIN"],
            os.environ["LATCH_OPA_POLICY_VERSION"],
            allow_local_http=os.environ.get("LATCH_LOCAL_BFF") == "1",
        )
    except (KeyError, ValueError):
        raise PolicyUnavailable("Resource policy is not configured") from None


def _session_handle(request: Request) -> str:
    handle = request.cookies.get(SESSION_COOKIE)
    if not handle:
        raise SessionRejected("Session required")
    return handle


@router.get("", response_model=CatalogResponse)
def catalog(request: Request) -> JSONResponse:
    handle = _session_handle(request)
    sessions = _sessions()
    authenticated = sessions.authenticate(handle)
    items = ResourceConsumer(sessions, _policy()).catalog(authenticated)
    return JSONResponse(
        CatalogResponse(items=items).model_dump(mode="json"), headers=_HEADERS
    )


@router.get("/{resource_id}/content", response_model=ContentResponse)
def content(request: Request, resource_id: UUID) -> JSONResponse:
    handle = _session_handle(request)
    sessions = _sessions()
    authenticated = sessions.authenticate(handle)
    payload = ResourceConsumer(sessions, _policy()).consume(
        authenticated, resource_id, "resource.read"
    )
    return JSONResponse(
        ContentResponse(content=payload).model_dump(mode="json"), headers=_HEADERS
    )


@router.post("/{resource_id}/use", response_model=UseResponse)
def use(request: Request, resource_id: UUID, body: UseRequest) -> JSONResponse:
    handle = _session_handle(request)
    sessions = _sessions()
    authenticated = sessions.authenticate(handle)
    sessions.validate_write(
        authenticated,
        request.headers.getlist("origin"),
        request.headers.getlist("x-csrf-token"),
    )
    ResourceConsumer(sessions, _policy()).consume(
        authenticated, resource_id, "resource.use"
    )
    return JSONResponse(
        UseResponse(client_request_id=body.client_request_id).model_dump(mode="json"),
        headers=_HEADERS,
    )
