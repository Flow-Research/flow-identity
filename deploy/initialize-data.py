#!/usr/bin/env python3
"""Initialize fresh Flow Identity PostgreSQL state; never reset existing data."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import stat


def postgres_initialization_sql(identity_password: str) -> str:
    """Build the isolated flow_identity role and database grants."""
    if not re.fullmatch(r"[0-9a-f]{64}", identity_password):
        raise ValueError("database initialization requires a generated 64-char hex credential")
    return (
        "CREATE ROLE flow_identity LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
        f"NOREPLICATION NOBYPASSRLS PASSWORD '{identity_password}';\n"
        "ALTER DATABASE flow_identity OWNER TO flow_identity;\n"
        "REVOKE ALL ON DATABASE flow_identity FROM PUBLIC;\n"
        "GRANT CONNECT ON DATABASE flow_identity TO flow_identity;\n"
    )


def initialize(root: Path) -> dict[str, str]:
    if os.geteuid() != 0:
        raise ValueError("initialization requires root to set non-root file ownership")
    if (
        not root.is_absolute()
        or root != root.resolve(strict=False)
        or root == Path("/")
        or any(char.isspace() or char in ":," for char in str(root))
    ):
        raise ValueError("state root must be a canonical absolute path")
    for parent in root.parents:
        metadata = parent.lstat()
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != 0
            or stat.S_IMODE(metadata.st_mode) & 0o022
        ):
            raise ValueError("state ancestors must be root-owned and not group/world writable")
    # Refuse existing state; never rotate credentials or delete data on retry.
    root.mkdir(mode=0o711)
    os.chmod(root, 0o711)
    pg_dir = root / "postgres"
    pg_dir.mkdir(mode=0o700)
    os.chown(pg_dir, 999, 999)

    postgres_password = secrets.token_hex(32)
    identity_password = secrets.token_hex(32)
    contents = {
        "postgres_password": (postgres_password + "\n", 999, 999),
        "postgres_init.sql": (postgres_initialization_sql(identity_password), 999, 999),
        "identity_database_password": (identity_password + "\n", 1000, 1000),
    }
    for name, (content, uid, gid) in contents.items():
        descriptor = os.open(root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "w") as stream:
            stream.write(content)
            stream.flush()
            os.fchown(stream.fileno(), uid, gid)
            os.fchmod(stream.fileno(), 0o400)
            os.fsync(stream.fileno())
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return {
        "FLOW_IDENTITY_POSTGRES_DATA_DIR": str(pg_dir),
        "FLOW_IDENTITY_POSTGRES_PASSWORD_FILE": str(root / "postgres_password"),
        "FLOW_IDENTITY_POSTGRES_INIT_SQL_FILE": str(root / "postgres_init.sql"),
        "FLOW_IDENTITY_DATABASE_PASSWORD_FILE": str(root / "identity_database_password"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("/var/lib/flow-identity"))
    args = parser.parse_args()
    try:
        paths = initialize(args.root)
    except (OSError, ValueError) as exc:
        print(f"Flow Identity data initialization failed: {exc}")
        return 1
    print(json.dumps(paths, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
