"""Create stable, private credentials for the repository's disposable cluster."""

import os
import secrets
import tempfile
from pathlib import Path


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    destination = root / ".local" / "postgres.env"
    destination.parent.mkdir(mode=0o700, exist_ok=True)
    names = [line.removesuffix("=") for line in (root / ".env.example").read_text().splitlines()]
    with tempfile.NamedTemporaryFile(dir=destination.parent) as credentials:
        credentials.write("".join(f"{name}={secrets.token_hex(32)}\n" for name in names).encode())
        credentials.flush()
        try:
            # Publish the complete file atomically and preserve credentials for existing volumes.
            os.link(credentials.name, destination)
        except FileExistsError:
            pass
    if destination.is_symlink() or not destination.is_file() or destination.stat().st_mode & 0o077:
        raise SystemExit("Expected a private local credential file at .local/postgres.env")


if __name__ == "__main__":
    main()
