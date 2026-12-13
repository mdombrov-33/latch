# Verified backend versions

F001 was verified on macOS arm64 with CPython 3.12.12 and uv 0.13.13. The project targets the Python 3.12 minor series. Linux runtime verification remains pending.

| Component | Version | Role |
|---|---|---|
| FastAPI | 0.168.0 | HTTP application |
| Starlette | 1.10.0 | ASGI routing and test client |
| Uvicorn | 0.56.0 | ASGI server |
| httpx2 | 2.18.1 | Transport dependency for FastAPI's test client |
| pytest | 9.2.0 | Test runner |
| Ruff | 0.17.7 | Lint and formatting checks |
| mypy | 2.4.1 | Strict type checks |

`backend/uv.lock` records the resolved dependency graph. Run `just verify F001` at the repository root to check the lockfile and exercise the HTTP endpoints, lint, formatting, and type checks.
