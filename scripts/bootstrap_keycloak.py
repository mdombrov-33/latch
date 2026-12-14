"""Generate private client and user credentials for the disposable Keycloak realm."""

import re
import secrets
from pathlib import Path

from bootstrap_postgres import write_local_env


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    postgres = root / ".local" / "postgres.env"
    if (
        postgres.is_symlink()
        or not postgres.is_file()
        or postgres.stat().st_mode & 0o077
    ):
        raise SystemExit("Run PostgreSQL credential bootstrap first")
    match = re.search(
        r"^LATCH_KEYCLOAK_PASSWORD=([0-9a-f]{64})$", postgres.read_text(), re.M
    )
    if match is None:
        raise SystemExit("Expected a generated Keycloak database password")
    realm = (root / "infra" / "keycloak" / "access-lab-realm.json").read_text()
    names = sorted(set(re.findall(r"\$\{(KC_LAB_[A-Z0-9_]+)\}", realm)))
    if not names:
        raise SystemExit("No Keycloak credential placeholders found")
    destination = root / ".local" / "keycloak.env"
    write_local_env(
        destination,
        {"KC_DB_PASSWORD": match[1], **{name: secrets.token_hex(32) for name in names}},
    )
    lines = destination.read_text().splitlines()
    entries = [re.fullmatch(r"(KC_[A-Z0-9_]+)=([0-9a-f]{64})", line) for line in lines]
    values = {entry[1]: entry[2] for entry in entries if entry is not None}
    if (
        len(lines) != len(names) + 1
        or values.keys() != {"KC_DB_PASSWORD", *names}
        or values["KC_DB_PASSWORD"] != match[1]
    ):
        raise SystemExit(
            "Expected complete Keycloak credentials matching the local database"
        )


if __name__ == "__main__":
    main()
