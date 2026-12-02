"""Unit tests for standalone Flow Identity deployment helpers."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


init_data = _load("flow_identity_init_data", "deploy/initialize-data.py")
bootstrap_admin = _load("flow_identity_bootstrap_admin", "deploy/bootstrap-admin.py")


class DeployHelperTests(unittest.TestCase):
    def test_postgres_init_sql_enforces_hex_credential_and_isolated_role(self):
        sql = init_data.postgres_initialization_sql("a" * 64)
        self.assertIn("CREATE ROLE flow_identity LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE", sql)
        self.assertIn("REVOKE ALL ON DATABASE flow_identity FROM PUBLIC;", sql)
        for bad in ("short", "g" * 64, "a" * 63 + "'"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                init_data.postgres_initialization_sql(bad)

    def test_parse_env_file_ignores_comments_and_blank_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            env = Path(directory) / "env"
            env.write_text("# comment\n\nCOMPOSE_PROJECT_NAME=flow-identity\nFLOW_IDENTITY_HOSTNAME=identity.example\n", encoding="utf-8")
            parsed = bootstrap_admin.parse_env_file(env)
            self.assertEqual(parsed["COMPOSE_PROJECT_NAME"], "flow-identity")
            self.assertEqual(parsed["FLOW_IDENTITY_HOSTNAME"], "identity.example")

    def test_compose_and_caddyfile_stay_loopback_only(self):
        compose = (ROOT / "deploy/compose.yml").read_text(encoding="utf-8")
        self.assertIn("127.0.0.1:18443:8443", compose)
        self.assertIn("127.0.0.1:18080:18080", compose)
        self.assertIn("read_only: true", compose)
        self.assertNotIn("WORKSTREAM_DATABASE_URL", compose)
        caddy = (ROOT / "deploy/Caddyfile").read_text(encoding="utf-8")
        self.assertIn("https://127.0.0.1:18443", caddy)
        self.assertIn("http://127.0.0.1:18080", caddy)
        self.assertIn("respond @registration 404", caddy)
        self.assertNotIn("WORKSTREAM_PUBLIC_HOSTNAME", caddy)


if __name__ == "__main__":
    unittest.main()
