#!/usr/bin/env python3
"""Create Keycloak's temporary bootstrap administrator while keycloak is stopped."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import stat
import subprocess
from uuid import uuid4


def parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError(f"Invalid env line in {path}")
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
    return values


def validate_password_file(password_path: Path, forbidden_paths: list[Path]) -> None:
    if (
        not password_path.is_absolute()
        or password_path != password_path.resolve(strict=True)
        or any(char.isspace() or char in ":," for char in str(password_path))
    ):
        raise ValueError("bootstrap password must have a canonical private file path")
    metadata = password_path.lstat()
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != 1000
        or metadata.st_gid != 1000
        or stat.S_IMODE(metadata.st_mode) != 0o400
    ):
        raise ValueError("bootstrap password must be a regular file owned by 1000:1000 mode 0400")
    if metadata.st_size == 0 or metadata.st_size > 4096 or metadata.st_nlink != 1:
        raise ValueError("bootstrap password must be a non-empty bounded independent file")
    for other in forbidden_paths:
        if other.exists() and os.path.samestat(metadata, other.stat()):
            raise ValueError("bootstrap password must not reuse identity runtime credentials")


def bootstrap(env_file: Path, password_path: Path, compose_file: Path) -> None:
    values = parse_env_file(env_file)
    project = values.get("COMPOSE_PROJECT_NAME", "flow-identity")
    forbidden = [
        Path(values[key])
        for key in (
            "FLOW_IDENTITY_DATABASE_PASSWORD_FILE",
            "FLOW_IDENTITY_TLS_CERT_FILE",
            "FLOW_IDENTITY_TLS_KEY_FILE",
        )
        if values.get(key)
    ]
    validate_password_file(password_path, forbidden)
    running = subprocess.run(
        [
            "docker", "ps", "--quiet",
            "--filter", f"label=com.docker.compose.project={project}",
            "--filter", "label=com.docker.compose.service=keycloak",
        ],
        check=True, capture_output=True, text=True, timeout=30,
    )
    if running.stdout.strip():
        raise RuntimeError("stop the keycloak service before offline bootstrap")

    container = "flow-identity-bootstrap-" + uuid4().hex
    try:
        result = subprocess.run(
            [
                "docker", "compose",
                "--project-name", project,
                "--env-file", str(env_file),
                "--file", str(compose_file),
                "run", "--rm", "--no-deps", "--name", container,
                "-e", "KC_BOOTSTRAP_ADMIN_PASSWORD_FILE=/run/identity/bootstrap-password",
                "-v", f"{password_path}:/run/identity/bootstrap-password:ro",
                "keycloak",
                "bootstrap-admin", "user", "--optimized",
                "--username", "flow-bootstrap",
                "--password:env", "KC_BOOTSTRAP_ADMIN_PASSWORD",
                "--no-prompt",
            ],
            check=False, capture_output=True, timeout=390,
        )
    finally:
        subprocess.run(["docker", "rm", "-fv", container], check=False, capture_output=True, timeout=30)
    if result.returncode != 0:
        raise RuntimeError("Keycloak offline bootstrap failed; no credentials were printed")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", required=True, type=Path)
    parser.add_argument("--password-file", required=True, type=Path)
    parser.add_argument(
        "--compose-file",
        type=Path,
        default=Path(__file__).resolve().with_name("compose.yml"),
    )
    args = parser.parse_args()
    try:
        bootstrap(args.env_file, args.password_file, args.compose_file)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"Identity bootstrap failed: {exc}")
        return 1
    print("Temporary administrator flow-bootstrap created. Establish a named MFA admin, then remove it.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
