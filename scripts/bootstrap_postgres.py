"""Create stable, private credentials for the repository's disposable cluster."""

import os
import secrets
import tempfile
from pathlib import Path


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    destination = root / ".local" / "postgres.env"
    names = [
        line.removesuffix("=")
        for line in (root / ".env.example").read_text().splitlines()
    ]
    write_local_env(destination, {name: secrets.token_hex(32) for name in names})
    write_local_env(
        destination.with_name("expiry.env"),
        {"LATCH_EXPIRY_PASSWORD": secrets.token_hex(32)},
    )
    write_local_env(
        destination.with_name("workflow.env"),
        {"LATCH_WORKFLOW_PASSWORD": secrets.token_hex(32)},
    )


def write_local_env(destination: Path, values: dict[str, str]) -> None:
    destination.parent.mkdir(mode=0o700, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=destination.parent) as credentials:
        credentials.write(
            "".join(f"{name}={value}\n" for name, value in values.items()).encode()
        )
        credentials.flush()
        try:
            # Publish the complete file atomically and preserve credentials for existing volumes.
            os.link(credentials.name, destination)
        except FileExistsError:
            pass
    if (
        destination.is_symlink()
        or not destination.is_file()
        or destination.stat().st_mode & 0o077
    ):
        raise SystemExit(
            f"Expected a private local credential file at {destination.name}"
        )


if __name__ == "__main__":
    main()
