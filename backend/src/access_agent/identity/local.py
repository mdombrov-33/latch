"""Load generated credentials for the isolated local identity lab."""

import re
from pathlib import Path


def read_local_secret(filename: str, key: str) -> str:
    path = Path(__file__).resolve().parents[4] / ".local" / filename
    if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077:
        raise ValueError("Missing private local identity configuration")
    value = dict(line.split("=", 1) for line in path.read_text().splitlines())[key]
    if not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("Expected generated local identity credential")
    return value
