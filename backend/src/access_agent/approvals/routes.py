"""Expose pending proposals and decisions through authenticated reviewer sessions."""

from collections.abc import Callable, Coroutine
from typing import Annotated, Any, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.routing import APIRoute
from pydantic import BaseModel, ValidationError
from sqlalchemy.exc import SQLAlchemyError

from access_agent.approvals.contracts import (
    ApprovalPage,
    DecideApproval,
    ReviewProposal,
)
from access_agent.approvals.service import ApprovalService, ReviewNotFound
from access_agent.identity.keycloak import InvalidIdentity
from access_agent.identity.oauth import ProviderUnavailable
from access_agent.identity.routes import _HEADERS, _error, authenticate_browser
from access_agent.identity.sessions import SessionRejected, WriteForbidden
from access_agent.policy.client import (
    PolicyDenied,
    PolicyUnavailable,
    configured_policy,
)
from access_agent.runtime.controls import ControlSuspended
from access_agent.tickets.contracts import TicketStatus
from access_agent.tickets.service import InvalidCursor, TicketConflict


def _approval_error(status: Literal[404, 409, 422, 503]) -> JSONResponse:
    code, message = {
        404: ("approval_not_found", "Approval is unavailable."),
        409: ("approval_conflict", "The proposal has changed or is no longer pending."),
        422: ("invalid_request", "Request did not match the approval contract."),
        503: (
            "approval_unavailable",
            "Approval authorization is temporarily unavailable.",
        ),
    }[status]
    return JSONResponse(
        status_code=status,
        headers=_HEADERS,
        content={
            "error": {"code": code, "message": message, "correlation_id": str(uuid4())}
        },
    )


class _ApprovalRoute(APIRoute):
    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        handler = super().get_route_handler()

        async def handle(request: Request) -> Response:
            try:
                return await handler(request)
            except (RequestValidationError, InvalidCursor):
                return _approval_error(422)
            except SessionRejected:
                return _error(401)
            except WriteForbidden:
                return _error(403)
            except (ReviewNotFound, PolicyDenied):
                return _approval_error(404)
            except TicketConflict:
                return _approval_error(409)
            except (
                InvalidIdentity,
                ProviderUnavailable,
                PolicyUnavailable,
                ControlSuspended,
                SQLAlchemyError,
                ValidationError,
            ):
                return _approval_error(503)

        return handle


router = APIRouter(prefix="/api/v1/approvals", route_class=_ApprovalRoute)


def _respond(model: BaseModel, *, status: int = 200) -> JSONResponse:
    return JSONResponse(
        model.model_dump(mode="json"), headers=_HEADERS, status_code=status
    )


@router.get("/inbox", response_model=ApprovalPage)
def inbox(
    request: Request,
    cursor: Annotated[str | None, Query(min_length=1, max_length=120)] = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> JSONResponse:
    sessions, authenticated = authenticate_browser(request)
    return _respond(
        ApprovalService(sessions, configured_policy()).inbox(
            authenticated, cursor=cursor, limit=limit
        )
    )


@router.get("/tasks/{task_id}", response_model=ReviewProposal)
def detail(request: Request, task_id: UUID) -> JSONResponse:
    sessions, authenticated = authenticate_browser(request)
    return _respond(
        ApprovalService(sessions, configured_policy()).detail(authenticated, task_id)
    )


@router.post("/tasks/{task_id}/decision", response_model=TicketStatus, status_code=202)
def decide(request: Request, task_id: UUID, body: DecideApproval) -> JSONResponse:
    sessions, authenticated = authenticate_browser(request, write=True)
    return _respond(
        ApprovalService(sessions, configured_policy()).decide(
            authenticated, task_id, body
        ),
        status=202,
    )
