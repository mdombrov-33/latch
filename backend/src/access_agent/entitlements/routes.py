"""Expose the two browser write routes that can terminate access."""

from collections.abc import Callable, Coroutine
from typing import Annotated, Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.routing import APIRoute
from pydantic import AfterValidator, Field, ValidationError
from sqlalchemy.exc import SQLAlchemyError

from access_agent.entitlements.service import (
    EntitlementService,
    RevokedEntitlement,
    Termination,
)
from access_agent.identity.keycloak import InvalidIdentity
from access_agent.identity.oauth import ProviderUnavailable
from access_agent.identity.routes import _HEADERS, _error, authenticate_browser
from access_agent.identity.sessions import SessionRejected, WriteForbidden
from access_agent.policy.client import (
    PolicyDenied,
    PolicyUnavailable,
    configured_policy,
)
from access_agent.tickets.contracts import TaskVersion, clean_text
from access_agent.tickets.service import TicketConflict


class EmergencyRevoke(TaskVersion):
    reason: Annotated[
        str, Field(min_length=1, max_length=1000), AfterValidator(clean_text)
    ]


class _EntitlementRoute(APIRoute):
    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        handler = super().get_route_handler()

        async def handle(request: Request) -> Response:
            try:
                return await handler(request)
            except RequestValidationError:
                status, code, message = (
                    422,
                    "invalid_request",
                    "Invalid entitlement request.",
                )
            except SessionRejected:
                return _error(401)
            except WriteForbidden:
                return _error(403)
            except PolicyDenied:
                status, code, message = (
                    404,
                    "entitlement_not_found",
                    "Entitlement is unavailable.",
                )
            except TicketConflict:
                status, code, message = (
                    409,
                    "entitlement_conflict",
                    "Entitlement action conflicts with current state.",
                )
            except (
                InvalidIdentity,
                ProviderUnavailable,
                PolicyUnavailable,
                SQLAlchemyError,
                ValidationError,
            ):
                status, code, message = (
                    503,
                    "entitlement_unavailable",
                    "Entitlement authorization is temporarily unavailable.",
                )
            return JSONResponse(
                status_code=status,
                headers=_HEADERS,
                content={
                    "error": {
                        "code": code,
                        "message": message,
                        "correlation_id": str(uuid4()),
                    }
                },
            )

        return handle


router = APIRouter(prefix="/api/v1", route_class=_EntitlementRoute)


def _respond(
    request: Request,
    entitlement_id: UUID,
    action: Termination,
    body: TaskVersion,
    *,
    reason: str = "",
) -> JSONResponse:
    sessions, authenticated = authenticate_browser(request, write=True)
    result = EntitlementService(sessions, configured_policy()).revoke(
        authenticated, entitlement_id, action, body.expected_version, reason=reason
    )
    return JSONResponse(result.model_dump(mode="json"), headers=_HEADERS)


@router.post(
    "/entitlements/{entitlement_id}/relinquish", response_model=RevokedEntitlement
)
def relinquish(
    request: Request, entitlement_id: UUID, body: TaskVersion
) -> JSONResponse:
    return _respond(request, entitlement_id, "access.relinquish", body)


@router.post(
    "/admin/entitlements/{entitlement_id}/revoke", response_model=RevokedEntitlement
)
def emergency_revoke(
    request: Request, entitlement_id: UUID, body: EmergencyRevoke
) -> JSONResponse:
    return _respond(request, entitlement_id, "access.revoke", body, reason=body.reason)
