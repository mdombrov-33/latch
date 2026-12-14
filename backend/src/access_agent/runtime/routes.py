"""Browser controls for security administrators."""

from collections.abc import Callable, Coroutine
from typing import Annotated, Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.routing import APIRoute
from pydantic import AfterValidator, Field, ValidationError
from sqlalchemy.exc import SQLAlchemyError

from access_agent.approvals.service import ReviewNotFound
from access_agent.identity.keycloak import InvalidIdentity
from access_agent.identity.oauth import ProviderUnavailable
from access_agent.identity.routes import _HEADERS, _error, authenticate_browser
from access_agent.identity.sessions import SessionRejected, WriteForbidden
from access_agent.policy.client import (
    PolicyDenied,
    PolicyUnavailable,
    configured_policy,
)
from access_agent.runtime.controls import Capability, ControlSuspended
from access_agent.runtime.recovery import change_control, recover_task
from access_agent.tickets.contracts import (
    TaskVersion,
    TicketContract,
    TicketStatus,
    clean_text,
)
from access_agent.tickets.service import TicketConflict

Reason = Annotated[
    str, Field(min_length=1, max_length=1000), AfterValidator(clean_text)
]


class ChangeControl(TicketContract):
    enabled: Annotated[bool, Field(strict=True)]
    expected_epoch: Annotated[int, Field(strict=True, ge=0, lt=2**63 - 1)]
    reason: Reason


class ControlVersion(TicketContract):
    epoch: int


class RecoverTask(TaskVersion):
    reason: Reason


class _AdminRoute(APIRoute):
    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        handler = super().get_route_handler()

        async def handle(request: Request) -> Response:
            try:
                return await handler(request)
            except RequestValidationError:
                status, code, message = (
                    422,
                    "invalid_request",
                    "Invalid control request.",
                )
            except SessionRejected:
                return _error(401)
            except WriteForbidden:
                return _error(403)
            except (TicketConflict, ControlSuspended, PolicyDenied, ReviewNotFound):
                status, code, message = (
                    409,
                    "control_conflict",
                    "Action conflicts with current authority or state.",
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
                    "control_unavailable",
                    "Control service unavailable.",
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


router = APIRouter(prefix="/api/v1/admin", route_class=_AdminRoute)


@router.post("/controls/{key}", response_model=ControlVersion)
def change(request: Request, key: Capability, body: ChangeControl) -> JSONResponse:
    sessions, principal = authenticate_browser(request, write=True)
    epoch = change_control(
        sessions,
        principal,
        key,
        enabled=body.enabled,
        expected_epoch=body.expected_epoch,
        reason=body.reason,
    )
    return JSONResponse({"epoch": epoch}, headers=_HEADERS)


@router.post("/tasks/{task_id}/recover", status_code=202, response_model=TicketStatus)
def recover(request: Request, task_id: UUID, body: RecoverTask) -> JSONResponse:
    sessions, principal = authenticate_browser(request, write=True)
    status = recover_task(
        sessions,
        configured_policy(),
        principal,
        task_id,
        expected=body.expected_version,
        reason=body.reason,
    )
    return JSONResponse(
        status.model_dump(mode="json"), status_code=202, headers=_HEADERS
    )
