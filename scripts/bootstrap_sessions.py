"""Provision a private AEAD key for local browser sessions."""

from pathlib import Path
from secrets import token_hex

from bootstrap_postgres import write_local_env

if __name__ == "__main__":
    path = Path(__file__).resolve().parents[1] / ".local" / "sessions.env"
    write_local_env(path, {"LATCH_SESSION_KEY": token_hex(32)})
