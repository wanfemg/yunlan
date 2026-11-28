"""Regression coverage for the installer configuration used before Compose."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import docker_discovery as discovery

SPEC = importlib.util.spec_from_file_location("yunlan_installer", SCRIPTS / "configure-install.py")
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)


class InstallConfigurationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="yunlan-install-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
        (self.root / ".env.example").write_text(
            "APP_MODE=demo\nMAIN_DB_DRIVER=postgres\nMAIN_DB_DSN=\n"
            "NEWAPI_UPSTREAM=\nBIND_ADDRESS=127.0.0.1\nHOST_PORT=18080\n",
            encoding="utf-8",
        )

    def configure(self, environment=None, container=None, containers=None, arguments=(), mode="live"):
        self.output = io.StringIO()
        with (
            patch.object(sys, "argv", [
                "configure-install.py", "--root", str(self.root), "--" + mode, *arguments,
            ]),
            patch.dict(os.environ, environment or {}, clear=True),
            patch.object(installer, "saved_workspace_connections", autospec=True, return_value={}),
            patch.object(installer, "open_terminal", autospec=True, return_value=None),
            patch.object(installer, "select_container", autospec=True, return_value=container),
            patch.object(installer, "inspect_running_containers", autospec=True, return_value=containers or []),
            contextlib.redirect_stdout(self.output),
        ):
            return installer.main()

    def test_complete_fresh_live_configuration_without_tty_uses_access_defaults(self):
        self.assertEqual(self.configure({
            "MAIN_DB_DSN": "postgres://test:dummy@db:5432/newapi",
            "NEWAPI_UPSTREAM": "http://new-api:3000",
        }), 0)
        _, saved = installer.read_env(self.root / ".env")
        self.assertEqual(saved["APP_MODE"], "live")
        self.assertEqual(saved["BIND_ADDRESS"], "0.0.0.0")
        self.assertEqual(saved["HOST_PORT"], "18080")
        self.assertTrue(saved["ADMIN_TOKEN"])
        self.assertTrue(saved["FINANCE_PROXY_SECRET"])
        self.assertEqual(saved["LOGIN_PROBE_ENABLED"], "true")
        self.assertEqual(saved["PROBE_AUTO_INJECT"], "true")

    def test_existing_explicit_disabled_probe_is_preserved_and_explained(self):
        (self.root / ".env").write_text(
            "APP_MODE=live\nMAIN_DB_DRIVER=postgres\n"
            "MAIN_DB_DSN=postgres://test:dummy@db:5432/newapi\n"
            "NEWAPI_UPSTREAM=http://new-api:3000\nLOGIN_PROBE_ENABLED=false\n",
            encoding="utf-8",
        )
        self.assertEqual(self.configure(), 0)
        _, saved = installer.read_env(self.root / ".env")
        self.assertEqual(saved["LOGIN_PROBE_ENABLED"], "false")
        self.assertEqual(saved["PROBE_AUTO_INJECT"], "true")
        self.assertIn("LOGIN_PROBE_ENABLED=false", self.output.getvalue())

    def test_existing_live_configuration_without_probe_flags_uses_new_defaults(self):
        (self.root / ".env").write_text(
            "APP_MODE=live\nMAIN_DB_DRIVER=postgres\n"
            "MAIN_DB_DSN=postgres://test:dummy@db:5432/newapi\n"
            "NEWAPI_UPSTREAM=http://new-api:3000\n",
            encoding="utf-8",
        )
        self.assertEqual(self.configure(), 0)
        _, saved = installer.read_env(self.root / ".env")
        self.assertEqual(saved["LOGIN_PROBE_ENABLED"], "true")
        self.assertEqual(saved["PROBE_AUTO_INJECT"], "true")

    def test_environment_flags_override_old_explicit_disabled_settings(self):
        (self.root / ".env").write_text(
            "APP_MODE=live\nMAIN_DB_DRIVER=postgres\n"
            "MAIN_DB_DSN=postgres://test:dummy@db:5432/newapi\n"
            "NEWAPI_UPSTREAM=http://new-api:3000\n"
            "LOGIN_PROBE_ENABLED=false\nPROBE_AUTO_INJECT=false\n",
            encoding="utf-8",
        )
        self.assertEqual(self.configure({
            "LOGIN_PROBE_ENABLED": "1", "PROBE_AUTO_INJECT": "1",
        }), 0)
        _, saved = installer.read_env(self.root / ".env")
        self.assertEqual(saved["LOGIN_PROBE_ENABLED"], "true")
        self.assertEqual(saved["PROBE_AUTO_INJECT"], "true")

    def test_existing_explicit_disabled_auto_injection_is_preserved(self):
        (self.root / ".env").write_text(
            "APP_MODE=live\nMAIN_DB_DRIVER=postgres\n"
            "MAIN_DB_DSN=postgres://test:dummy@db:5432/newapi\n"
            "NEWAPI_UPSTREAM=http://new-api:3000\n"
            "LOGIN_PROBE_ENABLED=true\nPROBE_AUTO_INJECT=false\n",
            encoding="utf-8",
        )
        self.assertEqual(self.configure(), 0)
        _, saved = installer.read_env(self.root / ".env")
        self.assertEqual(saved["PROBE_AUTO_INJECT"], "false")

    def test_probe_environment_overrides_are_normalized_and_saved(self):
        settings = {
            "LOGIN_PROBE_ENABLED": "TRUE",
            "PROBE_AUTO_INJECT": "0",
            "PROBE_NGINX_CONF": "/www/server/panel/vhost/nginx/newapi.example.com.conf",
            "PROBE_ENTRY_ORIGIN": "https://newapi.example.com/",
            "PROBE_TRUSTED_PROXIES": "172.20.0.1/32,127.0.0.1/32",
        }
        self.assertEqual(self.configure({
            "MAIN_DB_DSN": "postgres://test:dummy@db:5432/newapi",
            "NEWAPI_UPSTREAM": "http://new-api:3000",
            **settings,
        }), 0)
        _, saved = installer.read_env(self.root / ".env")
        self.assertEqual(saved["LOGIN_PROBE_ENABLED"], "true")
        self.assertEqual(saved["PROBE_AUTO_INJECT"], "false")
        self.assertEqual(saved["PROBE_ENTRY_ORIGIN"], "https://newapi.example.com")
        self.assertEqual(saved["PROBE_NGINX_CONF"], settings["PROBE_NGINX_CONF"])
        self.assertEqual(saved["PROBE_TRUSTED_PROXIES"], settings["PROBE_TRUSTED_PROXIES"])

    def test_invalid_probe_boolean_does_not_save_or_expose_value(self):
        for key in ("LOGIN_PROBE_ENABLED", "PROBE_AUTO_INJECT"):
            with self.subTest(key=key):
                with self.assertRaises(installer.InstallError) as failure:
                    self.configure({
                        "MAIN_DB_DSN": "postgres://test:dummy@db:5432/newapi",
                        "NEWAPI_UPSTREAM": "http://new-api:3000",
                        key: "private-invalid-bool",
                    })
                self.assertIn(key, str(failure.exception))
                self.assertNotIn("private", str(failure.exception))
                self.assertFalse((self.root / ".env").exists())

    def test_invalid_probe_entry_origin_does_not_save_or_expose_credentials(self):
        with self.assertRaises(installer.InstallError) as failure:
            self.configure({
                "MAIN_DB_DSN": "postgres://test:dummy@db:5432/newapi",
                "NEWAPI_UPSTREAM": "http://new-api:3000",
                "PROBE_ENTRY_ORIGIN": "https://user:private-password@newapi.example.com/path",
            })
        self.assertNotIn("private", str(failure.exception))
        self.assertFalse((self.root / ".env").exists())

    def test_demo_without_upstream_does_not_enable_probe_from_template_default(self):
        with (self.root / ".env.example").open("a", encoding="utf-8") as example:
            example.write("LOGIN_PROBE_ENABLED=true\nPROBE_AUTO_INJECT=true\n")
        self.assertEqual(self.configure(mode="demo"), 0)
        _, saved = installer.read_env(self.root / ".env")
        self.assertEqual(saved["LOGIN_PROBE_ENABLED"], "false")
        self.assertEqual(saved["PROBE_AUTO_INJECT"], "true")

    def test_demo_explicitly_enabled_probe_requires_upstream(self):
        with self.assertRaisesRegex(installer.InstallError, "NEWAPI_UPSTREAM"):
            self.configure({"LOGIN_PROBE_ENABLED": "true"}, mode="demo")
        self.assertFalse((self.root / ".env").exists())

    def test_demo_with_upstream_can_enable_probe_by_default(self):
        self.assertEqual(self.configure({
            "NEWAPI_UPSTREAM": "http://new-api:3000",
        }, mode="demo"), 0)
        _, saved = installer.read_env(self.root / ".env")
        self.assertEqual(saved["LOGIN_PROBE_ENABLED"], "true")

    def test_invalid_saved_boolean_preserves_existing_configuration(self):
        path = self.root / ".env"
        original = (
            "APP_MODE=live\nMAIN_DB_DRIVER=postgres\n"
            "MAIN_DB_DSN=postgres://test:dummy@db:5432/newapi\n"
            "NEWAPI_UPSTREAM=http://new-api:3000\n"
            "LOGIN_PROBE_ENABLED=private-invalid-bool\n"
        )
        path.write_text(original, encoding="utf-8")
        with self.assertRaises(installer.InstallError):
            self.configure()
        self.assertEqual(path.read_text(encoding="utf-8"), original)

    def test_safe_auto_inject_read_does_not_query_saved_workspace_or_print_secrets(self):
        (self.root / ".env").write_text(
            "PROBE_AUTO_INJECT=true\nADMIN_TOKEN=private-token-value\n",
            encoding="utf-8",
        )
        output = io.StringIO()
        with (
            patch.object(sys, "argv", [
                "configure-install.py", "--root", str(self.root), "--read", "PROBE_AUTO_INJECT",
            ]),
            patch.object(installer, "saved_workspace_connections", autospec=True) as workspace,
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(installer.main(), 0)
        workspace.assert_not_called()
        self.assertEqual(output.getvalue(), "true\n")

    def test_explicit_nginx_path_is_preserved_without_reading_or_modifying_it(self):
        nginx_path = self.root / "external-nginx.conf"
        original = "server { listen 443; server_name newapi.example.com; }\n"
        nginx_path.write_text(original, encoding="utf-8")
        self.assertEqual(self.configure({
            "MAIN_DB_DSN": "postgres://test:dummy@db:5432/newapi",
            "NEWAPI_UPSTREAM": "http://new-api:3000",
            "PROBE_NGINX_CONF": str(nginx_path),
        }), 0)
        self.assertEqual(nginx_path.read_text(encoding="utf-8"), original)
        _, saved = installer.read_env(self.root / ".env")
        self.assertEqual(saved["PROBE_NGINX_CONF"], str(nginx_path))

    def test_fresh_live_configuration_without_tty_keeps_explicit_access_settings(self):
        self.assertEqual(self.configure({
            "MAIN_DB_DSN": "postgres://test:dummy@db:5432/newapi",
            "NEWAPI_UPSTREAM": "http://new-api:3000",
            "BIND_ADDRESS": "127.0.0.1",
            "HOST_PORT": "28080",
        }), 0)
        _, saved = installer.read_env(self.root / ".env")
        self.assertEqual(saved["BIND_ADDRESS"], "127.0.0.1")
        self.assertEqual(saved["HOST_PORT"], "28080")

    def test_explicit_image_overrides_are_saved_for_compose(self):
        images = {
            "YUNLAN_IMAGE": "example.invalid/site-admin:v1",
            "YUNLAN_FINANCE_IMAGE": "example.invalid/finance:v1",
            "YUNLAN_PROBE_IMAGE": "example.invalid/probe:v1",
        }
        self.assertEqual(self.configure({
            "MAIN_DB_DSN": "postgres://test:dummy@db:5432/newapi",
            "NEWAPI_UPSTREAM": "http://new-api:3000",
            **images,
        }), 0)
        _, saved = installer.read_env(self.root / ".env")
        for key, image in images.items():
            self.assertEqual(saved[key], image)

    def test_missing_required_database_without_tty_still_stops(self):
        with self.assertRaisesRegex(installer.InstallError, "--non-interactive"):
            self.configure({"NEWAPI_UPSTREAM": "http://new-api:3000"})
        self.assertFalse((self.root / ".env").exists())

    def test_missing_required_upstream_without_tty_still_stops(self):
        with self.assertRaisesRegex(installer.InstallError, "--non-interactive"):
            self.configure({"MAIN_DB_DSN": "postgres://test:dummy@db:5432/newapi"})
        self.assertFalse((self.root / ".env").exists())

    def test_automatic_newapi_discovery_without_tty_saves_connections_and_network(self):
        newapi = {
            "Name": "/new-api",
            "Config": {"Env": [
                "SQL_DSN=postgres://test:dummy@postgres:5432/newapi", "PORT=3000",
            ]},
            "HostConfig": {"NetworkMode": "newapi_default"},
            "NetworkSettings": {"Networks": {
                "newapi_default": {"IPAddress": "172.20.0.2", "Aliases": ["new-api"]},
            }},
        }
        database = {
            "Name": "/postgres",
            "Config": {"ExposedPorts": {"5432/tcp": {}}},
            "NetworkSettings": {"Networks": {
                "newapi_default": {"IPAddress": "172.20.0.3", "Aliases": ["postgres"]},
            }},
        }
        self.assertEqual(self.configure(container=newapi, containers=[newapi, database]), 0)
        _, saved = installer.read_env(self.root / ".env")
        self.assertEqual(saved["MAIN_DB_DSN"], "postgres://test:dummy@postgres:5432/newapi")
        self.assertEqual(saved["NEWAPI_UPSTREAM"], "http://new-api:3000")
        overlay = json.loads((self.root / ".yunlan.compose.yaml").read_text(encoding="utf-8"))
        self.assertEqual(overlay["networks"]["yunlan_external_1"]["name"], "newapi_default")


class DatabaseEndpointRewriteTests(unittest.TestCase):
    def test_postgres_keyword_dsn_without_port_updates_host_and_appends_port(self):
        original = "host=127.0.0.1 user=test password='keep\\' quote\\\\slash' dbname=newapi sslmode=disable"
        endpoint = discovery.parse_database_endpoint(original, "postgres")
        actual = discovery.replace_database_endpoint(original, endpoint, "postgres", 15432)
        self.assertEqual(actual, original.replace("host=127.0.0.1", "host=postgres") + " port=15432")
        self.assertEqual(discovery.parse_database_endpoint(actual, "postgres").host, "postgres")

    def test_postgres_keyword_dsn_with_port_keeps_other_parameters(self):
        original = "host='127.0.0.1' port=5432 user=test password='dummy pass' dbname=newapi"
        endpoint = discovery.parse_database_endpoint(original, "postgres")
        self.assertEqual(
            discovery.replace_database_endpoint(original, endpoint, "postgres", 15432),
            "host=postgres port=15432 user=test password='dummy pass' dbname=newapi",
        )


if __name__ == "__main__":
    unittest.main()
