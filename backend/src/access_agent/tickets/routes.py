"""Expose the ticket owner API using online browser authentication."""

from collections.abc import Callable, Coroutine
from typing import Annotated, Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.routing import APIRoute
from pydantic import BaseModel, ValidationError
from sqlalchemy.exc import SQLAlchemyError

from access_agent.domain.task import TaskState
from access_agent.identity.keycloak import InvalidIdentity
from access_agent.identity.oauth import ProviderUnavailable
from access_agent.identity.routes import _HEADERS, _error, authenticate_browser
from access_agent.identity.sessions import (
    AuthenticatedSession,
    SessionRejected,
    WriteForbidden,
)
from access_agent.runtime.admission import RETRY_AFTER_SECONDS, AdmissionLimited
from access_agent.runtime.controls import ControlSuspended
from access_agent.tickets.contracts import (
    ClarifyTicket,
    ConfirmTicket,
    CreateTicket,
    TaskVersion,
    TicketDetail,
    TicketPage,
    TicketStatus,
)
from access_agent.tickets.service import (
    InvalidCursor,
    TicketConflict,
    TicketNotFound,
    TicketService,
)

_ERRORS = {
    404: ("ticket_not_found", "Ticket is unavailable."),
    409: (
        "ticket_conflict",
        "The request conflicts with the current ticket or request key.",
    ),
    422: ("invalid_request", "Request did not match the ticket contract."),
    429: ("ticket_admission_limited", "Ticket limit reached. Retry later."),
    503: ("ticket_unavailable", "Ticket service is temporarily unavailable."),
}


def _ticket_error(status: int) -> JSONResponse:
    code, message = _ERRORS[status]
    return JSONResponse(
        status_code=status,
        headers=_HEADERS,
        content={
            "error": {"code": code, "message": message, "correlation_id": str(uuid4())}
        },
    )


class _TicketRoute(APIRoute):
    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        handler = super().get_route_handler()

        async def handle(request: Request) -> Response:
            try:
                return await handler(request)
            except (RequestValidationError, InvalidCursor):
                return _ticket_error(422)
            except SessionRejected:
                return _error(401)
            except WriteForbidden:
                return _error(403)
            except TicketNotFound:
                return _ticket_error(404)
            except TicketConflict:
                return _ticket_error(409)
            except AdmissionLimited:
                response = _ticket_error(429)
                response.headers["Retry-After"] = str(RETRY_AFTER_SECONDS)
                return response
            except (
                InvalidIdentity,
                ProviderUnavailable,
                ControlSuspended,
                SQLAlchemyError,
                ValidationError,
            ):
                return _ticket_error(503)

        return handle


router = APIRouter(prefix="/api/v1/tickets", route_class=_TicketRoute)


def _authorize(
    request: Request, *, write: bool = False
) -> tuple[TicketService, AuthenticatedSession]:
    sessions, authenticated = authenticate_browser(request, write=write)
    return TicketService(sessions), authenticated


def _respond(model: BaseModel, status: int = 200) -> JSONResponse:
    return JSONResponse(
        model.model_dump(mode="json"), status_code=status, headers=_HEADERS
    )


@router.post("", response_model=TicketStatus, status_code=202)
def create(request: Request, body: CreateTicket) -> JSONResponse:
    service, session = _authorize(request, write=True)
    return _respond(service.create(session, body), 202)


@router.get("", response_model=TicketPage)
def list_tickets(
    request: Request,
    cursor: Annotated[str | None, Query(min_length=1, max_length=120)] = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
    state: TaskState | None = None,
) -> JSONResponse:
    service, session = _authorize(request)
    return _respond(service.list(session, cursor=cursor, limit=limit, state=state))


@router.get("/{ticket_id}", response_model=TicketDetail)
def detail(request: Request, ticket_id: UUID) -> JSONResponse:
    service, session = _authorize(request)
    return _respond(service.detail(session, ticket_id))


@router.post(
    "/{ticket_id}/clarifications", response_model=TicketStatus, status_code=202
)
def clarify(request: Request, ticket_id: UUID, body: ClarifyTicket) -> JSONResponse:
    service, session = _authorize(request, write=True)
    return _respond(service.clarify(session, ticket_id, body), 202)


@router.post("/{ticket_id}/confirm", response_model=TicketStatus, status_code=202)
def confirm(request: Request, ticket_id: UUID, body: ConfirmTicket) -> JSONResponse:
    service, session = _authorize(request, write=True)
    return _respond(service.confirm(session, ticket_id, body), 202)


@router.post("/{ticket_id}/cancel", response_model=TicketStatus)
def cancel(request: Request, ticket_id: UUID, body: TaskVersion) -> JSONResponse:
    service, session = _authorize(request, write=True)
    return _respond(service.cancel(session, ticket_id, body.expected_version))


@router.post("/{ticket_id}/reauth", response_model=TicketStatus, status_code=202)
def reauth(request: Request, ticket_id: UUID, body: TaskVersion) -> JSONResponse:
    service, session = _authorize(request, write=True)
    return _respond(service.reauth(session, ticket_id, body.expected_version), 202)
