# Verified backend versions

F001 was verified on macOS arm64 with CPython 3.12.12 and uv 0.13.13. The project targets the Python 3.12 minor series. The F002 backend regression run also exercised F001 on Linux arm64 with CPython 3.12.16 and uv 0.13.13.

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

F002 resolves psycopg and psycopg-binary 3.3.10 for the database tests. The official PostgreSQL 17.12 Bookworm image was pulled and its binary executed on Linux arm64 and amd64. The live database test suite ran on Linux arm64.

F003 promotes psycopg 3.3.10 to a backend dependency and adds SQLAlchemy 2.1.10 and Alembic 1.20.1. Alembic generated revision `080691f98d94` from the application models against PostgreSQL 17.12. Review confirmed the upgrade creates three application tables and the downgrade drops them in reverse dependency order. The reviewed revision grants the runtime role read access to those tables only.

F009 uses OPA 1.23.2 and Rego v1. The live integration and CLI checks used the official Linux arm64 image `openpolicyagent/opa:1.23.2-static@sha256:b80fa434c2b3bc6ebe218cb5d49dc4569eaf9fa2c17f49240345c87e63983de3`. OPA built the reviewed `access-v1` archive reproducibly. Its checksum is recorded in `policies/access.tar.gz.sha256`. The decision client reuses locked httpx2 2.18.1. [OPA 1.23.2 release](https://github.com/open-policy-agent/opa/releases/tag/v1.23.2)
