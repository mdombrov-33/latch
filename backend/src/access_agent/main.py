"""HTTP entry point for the Enterprise Access Agent."""

from typing import Literal

from fastapi import FastAPI

from access_agent.identity.routes import router

app = FastAPI(title="Enterprise Access Agent", debug=False)
app.include_router(router)


@app.get("/health/live")
def liveness() -> dict[str, Literal["ok"]]:
    return {"status": "ok"}
