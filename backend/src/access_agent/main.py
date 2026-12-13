"""HTTP entry point for the Enterprise Access Agent."""

from typing import Literal

from fastapi import FastAPI

app = FastAPI(title="Enterprise Access Agent", debug=False)


@app.get("/health/live")
def liveness() -> dict[str, Literal["ok"]]:
    return {"status": "ok"}
