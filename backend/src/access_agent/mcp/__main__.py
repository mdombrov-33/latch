"""Run the private MCP process on the isolated local lab's loopback network."""

import os

import uvicorn

from access_agent.db.local import local_app_engine
from access_agent.identity.delegation import DelegatedTokenVerifier
from access_agent.identity.keycloak import LOCAL_ISSUER, KeycloakIdentity
from access_agent.identity.local import read_local_secret
from access_agent.identity.task_grants import TaskGrantVerifier
from access_agent.mcp.server import create_mcp_app
from access_agent.policy.client import PolicyClient

LOCAL_HOST = "127.0.0.1"
LOCAL_PORT = 58021


def main() -> None:
    try:
        engine = local_app_engine("latch_app")
        tokens = DelegatedTokenVerifier(
            KeycloakIdentity(LOCAL_ISSUER, allow_local_http=True),
            read_local_secret("keycloak.env", "KC_LAB_MCP_SECRET"),
        )
        policy = PolicyClient(
            os.environ["LATCH_OPA_ORIGIN"],
            os.environ["LATCH_OPA_POLICY_VERSION"],
            allow_local_http=True,
        )
    except (KeyError, OSError, ValueError, RuntimeError):
        raise SystemExit("Private MCP configuration unavailable") from None

    uvicorn.run(
        create_mcp_app(TaskGrantVerifier(engine, tokens, policy)),
        host=LOCAL_HOST,
        port=LOCAL_PORT,
        access_log=False,
        proxy_headers=False,
    )


if __name__ == "__main__":
    main()
