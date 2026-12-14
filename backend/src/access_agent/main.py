"""HTTP entry point for the Enterprise Access Agent."""

from typing import Literal

from fastapi import FastAPI

from access_agent.approvals.routes import router as approval_router
from access_agent.entitlements.routes import router as entitlement_router
from access_agent.identity.routes import router as identity_router
from access_agent.resources.routes import router as resource_router
from access_agent.runtime.routes import router as admin_router
from access_agent.tickets.routes import router as ticket_router

app = FastAPI(title="Enterprise Access Agent", debug=False)
app.include_router(identity_router)
app.include_router(resource_router)
app.include_router(ticket_router)
app.include_router(approval_router)
app.include_router(entitlement_router)
app.include_router(admin_router)


@app.get("/health/live")
def liveness() -> dict[str, Literal["ok"]]:
    return {"status": "ok"}
