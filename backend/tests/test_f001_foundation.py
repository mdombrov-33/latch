"""Exercise the initial HTTP routes through the real FastAPI app."""

from fastapi.testclient import TestClient

from access_agent.main import app


def test_liveness_returns_process_status() -> None:
    with TestClient(app) as client:
        response = client.get("/health/live")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_unknown_route_returns_generic_404() -> None:
    with TestClient(app) as client:
        response = client.get("/missing-route")

    assert response.status_code == 404
    assert response.json() == {"detail": "Not Found"}
