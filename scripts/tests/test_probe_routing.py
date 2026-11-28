"""Conservative ingress matching and rollback tests without a real host Nginx."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
SPEC = importlib.util.spec_from_file_location("yunlan_probe_routing", SCRIPTS / "probe-routing.py")
routing = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = routing
SPEC.loader.exec_module(routing)


def site(origin="http://127.0.0.1:3000", name="api.example.com", extra=""):
    return (
        "server {\n listen 80;\n server_name " + name + ";\n"
        " # quoted braces and variables are data\n"
        ' set $sample "brace { and } ${variable}";\n'
        " location / {\n   proxy_pass " + origin + ";\n"
        "   proxy_read_timeout 86400;\n }\n"
        " location /v1/ { proxy_pass http://model-backend:3000; }\n"
        + extra + "}\n"
    )


class ParserTests(unittest.TestCase):
    def test_comments_quotes_variable_braces_and_unrelated_sites_are_preserved(self):
        original = site() + site("http://other:4000", "other.example.com")
        candidate = routing.find_candidate({"/etc/nginx/sites/api.conf": original}, {"http://localhost:3000"})
        candidate["replacement"] = "http://127.0.0.1:18081"
        result = routing.patched_content(original.encode("utf-8"), candidate).decode("utf-8")
        self.assertIn("proxy_pass http://127.0.0.1:18081;", result)
        self.assertIn("proxy_read_timeout 86400;", result)
        self.assertIn("location /v1/ { proxy_pass http://model-backend:3000; }", result)
        self.assertIn(site("http://other:4000", "other.example.com"), result)
        self.assertIn('set $sample "brace { and } ${variable}";', result)
        for key, value in (
            ("Host", "$http_host"), ("X-Real-IP", "$remote_addr"),
            ("X-Forwarded-For", "$remote_addr"), ("X-Forwarded-Proto", "$scheme"),
        ):
            self.assertIn("proxy_set_header " + key + " " + value + ";", result)

    def test_literal_brace_inside_quoted_argument_is_not_a_block(self):
        routing.parse_nginx('server { set $open "{"; set $close "}"; location / { proxy_pass http://x:80; } }')

    def test_malformed_quotes_or_blocks_fail(self):
        for text in ("server {", 'server { set $x "unterminated; }', "server }", "server { proxy_pass x }"):
            with self.subTest(text=text):
                with self.assertRaises(routing.RoutingError):
                    routing.parse_nginx(text)

    def test_ambiguous_entries_fail_and_explicit_origin_selects_one(self):
        configurations = {"/etc/a.conf": site(), "/etc/b.conf": site(name="second.example.com")}
        with self.assertRaises(routing.RoutingError):
            routing.find_candidate(configurations, {"http://127.0.0.1:3000"})
        candidate = routing.find_candidate(
            configurations, {"http://127.0.0.1:3000"}, "http://second.example.com",
        )
        self.assertEqual(candidate["path"], "/etc/b.conf")

    def test_variable_uri_multiple_proxy_or_auth_shadow_does_not_match(self):
        variants = (
            site("http://$backend:3000"),
            site("http://127.0.0.1:3000/api"),
            site().replace("proxy_read_timeout", "proxy_pass http://other:3000; proxy_read_timeout"),
            site(extra="location /api/ { proxy_pass http://127.0.0.1:3000; }\n"),
            site(extra="location ~ \\.php$ { return 404; }\n"),
            site().replace("proxy_read_timeout 86400;", "include /etc/nginx/root-proxy.conf;"),
        )
        for text in variants:
            with self.subTest(text=text):
                with self.assertRaises(routing.RoutingError):
                    routing.find_candidate({"/etc/a.conf": text}, {"http://127.0.0.1:3000"})

    def test_existing_safe_headers_are_preserved_and_duplicates_rejected(self):
        headers = (
            "proxy_set_header Host $host;\n"
            "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
            "proxy_set_header X-Forwarded-Proto $scheme;\n"
        )
        original = site().replace("proxy_read_timeout", headers + "proxy_read_timeout")
        candidate = routing.find_candidate({"/etc/a.conf": original}, {"http://127.0.0.1:3000"})
        candidate["replacement"] = "http://127.0.0.1:18081"
        result = routing.patched_content(original.encode(), candidate).decode()
        self.assertEqual(result.count("proxy_set_header Host"), 1)
        self.assertIn("X-Forwarded-For $proxy_add_x_forwarded_for;", result)
        for header in ("proxy_set_header Host $http_host;", "proxy_set_header X-Forwarded-Proto $http_x_forwarded_proto;"):
            with self.assertRaises(routing.RoutingError):
                routing.find_candidate(
                    {"/etc/a.conf": original.replace("proxy_read_timeout", header + "proxy_read_timeout")},
                    {"http://127.0.0.1:3000"},
                )

    def test_harmless_active_includes_and_non_script_static_routes_are_supported(self):
        text = site().replace("listen 80;", "listen 80;\ninclude /etc/nginx/tls-settings.conf;")
        text = text.replace("proxy_read_timeout 86400;", "include /etc/nginx/proxy-headers.conf;\nproxy_read_timeout 86400;")
        text = text.replace("location /v1/", r"location ~* \.(css|png|jpg)$ { expires 1d; }" + "\nlocation /v1/")
        configurations = {
            "/etc/nginx/nginx.conf": "http { include /etc/nginx/api.conf; }",
            "/etc/nginx/api.conf": text,
            "/etc/nginx/tls-settings.conf": "ssl_protocols TLSv1.2 TLSv1.3;\naccess_log /var/log/nginx/api.log;",
            "/etc/nginx/proxy-headers.conf": "proxy_set_header Host $http_host;\n",
        }
        candidate = routing.find_candidate(configurations, {"http://127.0.0.1:3000"})
        self.assertEqual(candidate["path"], "/etc/nginx/api.conf")
        self.assertNotIn("proxy_set_header Host", candidate["header_insertion"])

    def test_included_auth_route_is_rejected_but_included_model_route_is_unchanged(self):
        configurations = {
            "/etc/nginx/api.conf": site().replace("listen 80;", "listen 80;\ninclude /etc/nginx/extra.conf;"),
            "/etc/nginx/extra.conf": "location /api/ { proxy_pass http://127.0.0.1:3000; }",
        }
        with self.assertRaises(routing.RoutingError):
            routing.find_candidate(configurations, {"http://127.0.0.1:3000"})
        configurations["/etc/nginx/extra.conf"] = "location /models/ { proxy_pass http://models:3000; }"
        routing.find_candidate(configurations, {"http://127.0.0.1:3000"})

    def test_origin_canonicalization_handles_default_ports_and_ipv6(self):
        self.assertEqual(routing.normalized_origin("http://LOCALHOST/"),
                         routing.normalized_origin("http://127.0.0.1:80"))
        self.assertEqual(routing.normalized_origin("https://[::1]/"), ("https", "::1", 443))
        with self.assertRaises(routing.RoutingError):
            routing.normalized_origin("https://user:private@host/")

    def test_dual_stack_panel_listeners_and_caret_root_are_supported(self):
        text = site().replace(
            "listen 80;", "listen 80;\nlisten [::]:80;\nlisten 443 ssl;\nlisten [::]:443 ssl;",
        ).replace("location / {", "location ^~ / {")
        candidate = routing.find_candidate(
            {"/etc/api.conf": text}, {"http://127.0.0.1:3000"}, "https://api.example.com",
        )
        self.assertEqual(candidate["vhost"]["address"], "127.0.0.1")
        self.assertEqual(candidate["vhost"]["scheme"], "https")

    def test_parent_custom_proxy_header_is_not_lost_by_inserted_location_headers(self):
        text = site().replace("listen 80;", "listen 80;\nproxy_set_header Authorization $http_authorization;")
        with self.assertRaises(routing.RoutingError):
            routing.find_candidate({"/etc/api.conf": text}, {"http://127.0.0.1:3000"})

    def test_root_location_in_server_include_keeps_leaf_source_offsets(self):
        configurations = {
            "/etc/nginx/nginx.conf": "http { include /etc/nginx/api.conf; }",
            "/etc/nginx/api.conf": (
                "server { listen 80; server_name api.example.com;"
                " include /etc/nginx/proxy/api/*.conf; }"
            ),
            "/etc/nginx/proxy/api/root.conf": (
                "# shared proxy fragment format\n"
                "location ^~ / { proxy_pass http://127.0.0.1:3000; proxy_buffering off; }\n"
            ),
        }
        candidate = routing.find_candidate(
            configurations, {"http://127.0.0.1:3000"}, explicit_path="/etc/nginx/api.conf",
        )
        self.assertEqual(candidate["path"], "/etc/nginx/proxy/api/root.conf")
        self.assertEqual(candidate["server_path"], "/etc/nginx/api.conf")
        candidate["replacement"] = "http://127.0.0.1:18081"
        patched = routing.patched_content(configurations[candidate["path"]].encode(), candidate)
        self.assertIn(b"proxy_pass http://127.0.0.1:18081;", patched)
        self.assertIn(b"proxy_buffering off;", patched)
        self.assertNotIn(b"server_name", patched)

    def test_shared_root_fragment_is_rejected_even_with_an_explicit_entry(self):
        configurations = {
            "/etc/nginx/nginx.conf": (
                "http { server { listen 80; server_name api.example.com; include /etc/nginx/root.conf; }"
                " server { listen 80; server_name other.example.com; include /etc/nginx/root.conf; } }"
            ),
            "/etc/nginx/root.conf": "location / { proxy_pass http://127.0.0.1:3000; }",
        }
        with self.assertRaises(routing.RoutingError):
            routing.find_candidate(configurations, {"http://127.0.0.1:3000"}, "http://api.example.com")

    def test_same_file_http_proxy_headers_are_not_lost(self):
        text = "http { proxy_set_header Authorization 'Bearer configured'; " + site() + " }"
        with self.assertRaises(routing.RoutingError):
            routing.find_candidate({"/etc/nginx/nginx.conf": text}, {"http://127.0.0.1:3000"})

    def test_unrelated_site_headers_do_not_count_as_parent_inheritance(self):
        other = site("http://other:3001", "other.example.com").replace(
            "proxy_read_timeout", "proxy_set_header Authorization $http_authorization; proxy_read_timeout",
        )
        candidate = routing.find_candidate(
            {"/etc/nginx/api.conf": site(), "/etc/nginx/other.conf": other},
            {"http://127.0.0.1:3000"},
        )
        self.assertEqual(candidate["path"], "/etc/nginx/api.conf")

    def test_nginx_include_wildcard_does_not_cross_directory_boundaries(self):
        configurations = {
            "/etc/nginx/nginx.conf": "http { include /etc/nginx/sites/*.conf; }",
            "/etc/nginx/sites/api.conf": site(),
            "/etc/nginx/sites/nested/root.conf": "location / { proxy_pass http://unrelated:3001; }",
        }
        self.assertEqual(
            routing.included_files("/etc/nginx/sites/*.conf", configurations),
            [str(Path("/etc/nginx/sites/api.conf"))],
        )

    def test_final_response_csp_intersects_policies_and_preserves_nonce_support(self):
        body = b'<script defer nonce="abc" src="/_siteadmin_probe/agent.js"></script>'
        for policy, expected in (
            ("", True),
            ("default-src 'self'", True),
            ("script-src 'nonce-abc' 'strict-dynamic'", True),
            ("script-src 'none'", False),
            ("script-src 'self',script-src 'none'", False),
            ("script-src 'none';script-src 'self'", False),
            ("script-src 'self';script-src-elem 'none'", False),
            ("script-src 'self';sandbox allow-same-origin", False),
        ):
            with self.subTest(policy=policy):
                self.assertEqual(routing.injected_script_allowed(
                    {"content-security-policy": policy}, body,
                ), expected)
        self.assertFalse(routing.injected_script_allowed(
            {}, b'<meta http-equiv="Content-Security-Policy" content="script-src \'none\'">' + body,
        ))
        self.assertFalse(routing.injected_script_allowed({}, b"<!-- " + body + b" -->"))

    def test_duplicate_csp_headers_are_not_lost_during_entry_verification(self):
        body = b'<script src="/_siteadmin_probe/agent.js"></script>'
        response = SimpleNamespace(
            status=200, read=lambda size: body,
            getheaders=lambda: [("Content-Security-Policy", "script-src 'none'"),
                                ("Content-Security-Policy", "script-src 'self'")],
        )
        connection = SimpleNamespace(request=lambda *args, **kwargs: None,
                                     getresponse=lambda: response, close=lambda: None)
        with patch.object(routing.http.client, "HTTPConnection", return_value=connection):
            _status, headers, returned = routing.local_get(routing.direct_endpoint("http://127.0.0.1:80"), "/login")
        self.assertFalse(routing.injected_script_allowed(headers, returned))


class UpstreamMetadataTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="yunlan-upstream-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.helper = routing.configuration_helper()
        self.container = {
            "Name": "/new-api", "State": {"Running": True},
            "Config": {"Env": ["PORT=3000"], "Labels": {
                "com.docker.compose.project.working_dir": "/opt/newapi",
                "com.docker.compose.project.config_files": "/opt/newapi/compose.yaml",
            }},
            "NetworkSettings": {
                "Networks": {"newapi_default": {"IPAddress": "172.20.0.2", "Aliases": ["new-api"]}},
                "Ports": {"3000/tcp": [{"HostIp": "0.0.0.0", "HostPort": "13000"}]},
            },
        }
        self.values = {"NEWAPI_UPSTREAM": "https://api.example.com"}

    def metadata(self, shared):
        with (
            patch.object(routing, "configuration_helper", return_value=self.helper),
            patch.object(self.helper, "select_container", return_value=self.container),
            patch.object(self.helper, "inspect_running_containers", return_value=[self.container]),
            patch.object(routing, "shared_networks", return_value=shared),
        ):
            return routing.upstream_details(self.root, self.values)

    def test_public_origin_uses_direct_container_transport_and_host_published_match(self):
        direct, origins, protected = self.metadata({"newapi_default"})
        self.assertEqual(direct, "http://new-api:3000")
        self.assertIn("http://127.0.0.1:13000", origins)
        self.assertIn("/opt/newapi", protected)
        self.assertEqual(self.values["NEWAPI_UPSTREAM"], "https://api.example.com")

    def test_missing_shared_network_or_stopped_container_is_not_guessed(self):
        with self.assertRaises(routing.RoutingError):
            self.metadata(set())
        self.container["State"]["Running"] = False
        with self.assertRaises(routing.RoutingError):
            self.metadata({"newapi_default"})

    def test_ambiguous_instances_require_explicit_container(self):
        other = dict(self.container, Name="/other-new-api", Id="b" * 64)
        with (
            patch.object(routing, "configuration_helper", return_value=self.helper),
            patch.object(self.helper, "select_container", return_value=self.container),
            patch.object(self.helper, "inspect_running_containers", return_value=[self.container, other]),
            patch.object(routing, "shared_networks", return_value={"newapi_default"}),
        ):
            with self.assertRaises(routing.RoutingError):
                routing.upstream_details(self.root, self.values)
            self.values["_NEWAPI_CONTAINER"] = "new-api"
            self.assertEqual(routing.upstream_details(self.root, self.values)[0], "http://new-api:3000")

    def test_internal_origin_remains_direct_but_probe_origin_loop_is_rejected(self):
        self.values["NEWAPI_UPSTREAM"] = "http://new-api:3000"
        self.assertEqual(self.metadata(set())[0], "http://new-api:3000")
        self.container["Config"]["Env"] = ["PORT=18081"]
        self.container["NetworkSettings"]["Networks"]["newapi_default"]["Aliases"].append("127.0.0.1")
        self.values["NEWAPI_UPSTREAM"] = "http://127.0.0.1:18081"
        with self.assertRaises(routing.RoutingError):
            self.metadata({"newapi_default"})

    def test_companion_panel_metadata_is_detected_by_file_stem(self):
        name = "api.example.com_8080"
        (self.root / name).mkdir()
        (self.root / name / (name + ".json")).write_text("{}", encoding="utf-8")
        with patch.object(routing, "PANEL_SITES", self.root):
            self.assertTrue(routing.managed_panel_project(Path("/etc/nginx/" + name + ".conf"), "api.example.com"))


class TransactionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="yunlan-routing-test-")
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        self.root = base / "yunlan"
        self.root.mkdir()
        self.external = base / "nginx"
        self.external.mkdir()
        self.path = self.external / "api.conf"
        self.original = site().encode("utf-8")
        self.path.write_bytes(self.original)
        self.env_path = self.root / ".env"
        self.env_path.write_text(
            "APP_MODE=live\nLOGIN_PROBE_ENABLED=true\nPROBE_AUTO_INJECT=true\n"
            "NEWAPI_UPSTREAM=http://new-api:3000\nPROBE_SHARED_SECRET=private-token-value\n",
            encoding="utf-8",
        )
        self.config_helper = routing.configuration_helper()
        self.addCleanup(patch.stopall)
        patch.object(self.config_helper, "saved_workspace_connections", return_value={}).start()
        patch.object(routing, "configuration_helper", return_value=self.config_helper).start()
        patch.object(routing, "nginx_executable", return_value="/usr/sbin/nginx").start()
        patch.object(routing, "nginx_files", return_value=[self.path]).start()
        patch.object(routing, "upstream_details", return_value=(
            "http://new-api:3000", ["http://127.0.0.1:3000"], [],
        )).start()
        patch.object(routing, "managed_panel_project", return_value=False).start()
        self.reload = patch.object(routing, "reload_nginx", autospec=True).start()
        self.generation = patch.object(routing, "probe_generation", return_value="old-generation").start()
        self.local_get = patch.object(routing, "local_get", side_effect=self.response).start()

    def response(self, endpoint, path, secret=""):
        if path.endswith("healthz"):
            return 200, {}, b'{"service":"login-probe","status":"ok"}'
        if path.endswith("/peer"):
            self.assertEqual(secret, "private-token-value")
            return 200, {}, b'{"peer_ip":"172.20.0.1","trusted_proxy":true}'
        if self.path.read_bytes() == self.original:
            return 200, {}, b"<html>Original login</html>"
        return 200, {
            "x-siteadmin-probe": "active", "x-siteadmin-probe-device": "enabled",
        }, b'<html><script defer src="/_siteadmin_probe/agent.js"></script></html>'

    def values(self):
        return routing.settings(self.root)[1]

    def prepare(self):
        return routing.prepare(self.root, self.values(), routing.read_state(self.root))

    def apply_ready(self):
        state = self.prepare()
        return routing.apply(self.root, self.values(), state)

    def test_prepare_only_changes_own_state_and_direct_transport_setting(self):
        state = self.prepare()
        self.assertEqual(state["status"], "prepared")
        self.assertEqual(self.path.read_bytes(), self.original)
        self.assertEqual(self.values()["PROBE_NEWAPI_UPSTREAM"], "http://new-api:3000")
        self.assertNotIn("private-token-value", (self.root / routing.STATE_NAME).read_text(encoding="utf-8"))

    def test_apply_backup_exact_peer_restart_verify_and_idempotent_prepare(self):
        state = self.prepare()
        state = routing.apply(self.root, self.values(), state)
        self.assertEqual(state["status"], "applied")
        self.assertEqual((self.root / state["backup"]).read_bytes(), self.original)
        self.assertEqual(self.values()["PROBE_TRUSTED_PROXIES"], "172.20.0.1/32")
        self.assertIn(b"proxy_pass http://127.0.0.1:18081;", self.path.read_bytes())
        with self.assertRaises(routing.RoutingError):
            routing.verify(self.root, self.values(), state)
        self.generation.return_value = "new-generation"
        state = routing.verify(self.root, self.values(), state)
        self.assertEqual(state["status"], "verified")
        original_backup = (self.root / state["backup"]).read_bytes()
        prepared = self.prepare()
        self.assertEqual(prepared["backup"], state["backup"])
        self.assertEqual((self.root / state["backup"]).read_bytes(), original_backup)

    def test_failed_nginx_validation_restores_exact_original_bytes(self):
        state = self.prepare()
        self.reload.side_effect = [routing.RoutingError("syntax failed"), None]
        with self.assertRaisesRegex(routing.RoutingError, "rolled_back"):
            routing.apply(self.root, self.values(), state)
        self.assertEqual(self.path.read_bytes(), self.original)
        self.assertEqual(routing.read_state(self.root)["status"], "rolled_back")
        self.assertEqual(self.reload.call_count, 2)

    def test_injection_proof_failure_rolls_back(self):
        state = self.prepare()
        self.local_get.side_effect = lambda endpoint, path, secret="": (
            self.response(endpoint, path, secret) if not path.endswith("/login") or self.path.read_bytes() == self.original
            else (200, {"x-siteadmin-probe": "active"}, b"<html>No injection</html>")
        )
        with self.assertRaisesRegex(routing.RoutingError, "rolled_back"):
            routing.apply(self.root, self.values(), state)
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_final_entry_csp_block_rolls_back_despite_probe_enabled_markers(self):
        state = self.prepare()
        response = self.local_get.side_effect
        def with_entry_policy(endpoint, path, secret=""):
            status, headers, body = response(endpoint, path, secret)
            if path == "/login" and self.path.read_bytes() != self.original:
                headers["content-security-policy"] = "script-src 'none'"
            return status, headers, body
        self.local_get.side_effect = with_entry_policy
        with self.assertRaisesRegex(routing.RoutingError, "rolled_back"):
            routing.apply(self.root, self.values(), state)
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_probe_setting_changes_after_prepare_are_rejected_before_entry_write(self):
        state = self.prepare()
        values = self.values()
        values["PROBE_NEWAPI_UPSTREAM"] = "http://unrelated:4000"
        with self.assertRaises(routing.RoutingError):
            routing.apply(self.root, values, state)
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_original_user_edits_prevent_apply_and_rollback(self):
        state = self.prepare()
        self.path.write_bytes(self.original + b"# user edit\n")
        with self.assertRaises(routing.RoutingError):
            routing.apply(self.root, self.values(), state)
        self.path.write_bytes(self.original)
        state = routing.apply(self.root, self.values(), state)
        modified = self.path.read_bytes() + b"# independent edit\n"
        self.path.write_bytes(modified)
        with self.assertRaises(routing.RoutingError):
            routing.rollback(self.root, state)
        self.assertEqual(self.path.read_bytes(), modified)

    def test_disable_prepare_restores_previous_managed_entry(self):
        state = self.apply_ready()
        values = self.values()
        values["LOGIN_PROBE_ENABLED"] = "false"
        result = routing.prepare(self.root, values, state)
        self.assertEqual(result["status"], "skipped")
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_changed_probe_port_replans_after_restoring_original(self):
        state = self.apply_ready()
        values = self.values()
        values["PROBE_HOST_PORT"] = "28081"
        revised = routing.prepare(self.root, values, state)
        self.assertEqual(revised["status"], "prepared")
        self.assertEqual(self.path.read_bytes(), self.original)
        self.assertEqual(revised["probe_origin"], "http://127.0.0.1:28081")
        self.assertEqual((self.root / state["backup"]).read_bytes(), self.original)

    def test_changed_explicit_container_replans_before_reusing_managed_route(self):
        state = self.apply_ready()
        state["container_name"] = "new-api-old"
        values = self.values()
        values["_NEWAPI_CONTAINER"] = "new-api-new"
        with patch.object(routing, "upstream_details", return_value=(
            "http://new-api-new:3000", ["http://127.0.0.1:3000"], [],
        )) as discovery:
            revised = routing.prepare(self.root, values, state)
        discovery.assert_called_once()
        self.assertEqual(revised["status"], "prepared")
        self.assertEqual(revised["direct_upstream"], "http://new-api-new:3000")
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_changed_include_after_prepare_prevents_route_switch(self):
        included = self.external / "extra.conf"
        included.write_text("location /models/ { proxy_pass http://models:3000; }\n", encoding="utf-8")
        self.original = site(extra="include " + included.as_posix() + ";\n").encode()
        self.path.write_bytes(self.original)
        with patch.object(routing, "nginx_files", return_value=[self.path, included]):
            state = self.prepare()
            included.write_text("location /api/user/login { proxy_pass http://new-api:3000; }\n",
                                encoding="utf-8")
            with self.assertRaises(routing.RoutingError):
                routing.apply(self.root, self.values(), state)
        self.assertEqual(self.path.read_bytes(), self.original)
        self.reload.assert_not_called()

    def test_new_glob_include_after_prepare_cannot_bypass_auth_observations(self):
        directory = self.external / "extra"
        directory.mkdir()
        self.original = site(extra="include " + directory.as_posix() + "/*.conf;\n").encode()
        self.path.write_bytes(self.original)
        files = [self.path]
        with patch.object(routing, "nginx_files", side_effect=lambda executable: list(files)):
            state = self.prepare()
            included = directory / "auth.conf"
            included.write_text("location /api/user/login { proxy_pass http://new-api:3000; }\n",
                                encoding="utf-8")
            files.append(included)
            with self.assertRaises(routing.RoutingError):
                routing.apply(self.root, self.values(), state)
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_include_change_after_apply_prevents_verified_status(self):
        included = self.external / "extra.conf"
        included.write_text("location /models/ { proxy_pass http://models:3000; }\n", encoding="utf-8")
        self.original = site(extra="include " + included.as_posix() + ";\n").encode()
        self.path.write_bytes(self.original)
        with patch.object(routing, "nginx_files", return_value=[self.path, included]):
            state = self.apply_ready()
            self.generation.return_value = "new-generation"
            included.write_text("location /api/user/login { proxy_pass http://new-api:3000; }\n",
                                encoding="utf-8")
            with self.assertRaises(routing.RoutingError):
                routing.verify(self.root, self.values(), state)
        self.assertEqual(state["status"], "applied")

    def test_rollback_then_reenable_preserves_the_original_backup(self):
        state = self.apply_ready()
        backup = state["backup"]
        routing.rollback(self.root, state)
        state = self.apply_ready()
        self.assertEqual(state["backup"], backup)
        self.assertEqual((self.root / backup).read_bytes(), self.original)

    def test_new_probe_generation_without_loaded_trust_does_not_verify(self):
        state = self.apply_ready()
        self.generation.return_value = "new-generation"
        previous = self.local_get.side_effect
        self.local_get.side_effect = lambda endpoint, path, secret="": (
            (200, {}, b'{"peer_ip":"172.20.0.1","trusted_proxy":false}')
            if path.endswith("/peer") else previous(endpoint, path, secret)
        )
        with self.assertRaises(routing.RoutingError):
            routing.verify(self.root, self.values(), state)

    def test_demo_and_explicit_disable_skip_without_nginx_or_docker(self):
        for settings in (
            {"APP_MODE": "demo"}, {"LOGIN_PROBE_ENABLED": "false"}, {"PROBE_AUTO_INJECT": "false"},
        ):
            with self.subTest(settings=settings), patch.object(routing, "upstream_details") as discovery:
                values = self.values()
                values.update(settings)
                result = routing.prepare(self.root, values, {})
                self.assertEqual(result["status"], "skipped")
                discovery.assert_not_called()
                self.assertEqual(self.path.read_bytes(), self.original)

    def test_project_owned_and_panel_managed_configurations_are_never_modified(self):
        original_path = self.path
        for location in (self.root / "newapi.conf", self.external / "newapi-project" / "api.conf"):
            with self.subTest(location=location):
                location.parent.mkdir(exist_ok=True)
                location.write_bytes(self.original)
                self.path = location
                with patch.object(routing, "nginx_files", return_value=[location]), patch.object(
                    routing, "upstream_details",
                    return_value=("http://new-api:3000", ["http://127.0.0.1:3000"], [location.parent]),
                ):
                    with self.assertRaises(routing.RoutingError):
                        self.prepare()
                self.assertEqual(location.read_bytes(), self.original)
        self.path = original_path
        with patch.object(routing, "managed_panel_project", return_value=True), patch.object(
            routing, "panel_helper", side_effect=routing.RoutingError("adapter unavailable"),
        ):
            with self.assertRaises(routing.RoutingError):
                self.prepare()
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_non_loopback_probe_and_self_loop_are_rejected(self):
        values = self.values()
        values["PROBE_BIND_ADDRESS"] = "0.0.0.0"
        with self.assertRaises(routing.RoutingError):
            routing.prepare(self.root, values, {})

    def test_cli_errors_hide_raw_subprocess_secrets_and_save_honest_state(self):
        errors, output = io.StringIO(), io.StringIO()
        with patch.object(routing, "nginx_files", side_effect=RuntimeError("private-token-value")), \
                contextlib.redirect_stderr(errors), contextlib.redirect_stdout(output):
            code = routing.main(["--root", str(self.root), "--action", "prepare"])
        self.assertEqual(code, 1)
        self.assertNotIn("private-token-value", errors.getvalue() + output.getvalue())
        self.assertEqual(routing.read_state(self.root)["status"], "manual_required")
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_rollback_without_state_is_a_safe_noop(self):
        self.assertEqual(routing.rollback(self.root, {}), {})
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_cli_rollback_works_without_a_readable_dotenv(self):
        state = self.apply_ready()
        self.env_path.write_text("invalid dotenv content\n", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(routing.main([
                "--root", str(self.root), "--action", "rollback",
            ]), 0)
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_invalid_state_does_not_overwrite_recovery_information(self):
        state_path = self.root / routing.STATE_NAME
        original = b"corrupt but recoverable state bytes\n"
        state_path.write_bytes(original)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(routing.main(["--root", str(self.root), "--action", "prepare"]), 1)
        self.assertEqual(state_path.read_bytes(), original)

    def test_saved_workspace_mode_and_upstream_win_without_dotenv_copy(self):
        original = self.env_path.read_bytes()
        self.config_helper.saved_workspace_connections.return_value = {
            "APP_MODE": "demo", "NEWAPI_UPSTREAM": "http://actual-instance:3000",
            "MAIN_DB_DSN": "private-saved-dsn",
        }
        values = self.values()
        self.assertEqual(values["APP_MODE"], "demo")
        self.assertEqual(values["NEWAPI_UPSTREAM"], "http://actual-instance:3000")
        self.assertNotIn("MAIN_DB_DSN", values)
        self.assertEqual(self.env_path.read_bytes(), original)

    def test_newapi_bind_mount_source_is_protected_as_exact_file_or_directory(self):
        with self.assertRaises(routing.RoutingError):
            routing.external_path(self.path, self.root, [self.path])
        with self.assertRaises(routing.RoutingError):
            routing.external_path(self.path, self.root, [self.external])

    def test_panel_rollback_checks_metadata_even_when_nginx_bytes_are_original(self):
        state = self.prepare()
        metadata = self.external / "panel.json"
        metadata.write_text("{}", encoding="utf-8")
        state["panel_plan"] = {"status": "prepared", "conf_path": str(self.path),
                               "metadata_path": str(metadata)}
        adapter = SimpleNamespace(rollback=lambda root, plan: dict(plan, status="rolled_back"))
        with patch.object(routing, "panel_helper", return_value=adapter) as get_adapter:
            routing.rollback(self.root, state)
        get_adapter.assert_called_once()

    def test_managed_panel_uses_adapter_without_raw_file_replacement(self):
        original_candidate = routing.find_candidate({str(self.path): self.original.decode()}, {"http://127.0.0.1:3000"})
        original_candidate["replacement"] = "http://127.0.0.1:18081"
        rendered = routing.patched_content(self.original, original_candidate)
        expected_hash = routing.digest(rendered)
        metadata = self.external / "panel.json"
        metadata.write_text("{}", encoding="utf-8")
        adapter = SimpleNamespace()
        adapter.prepare = lambda *args: {
            "expected_conf_hash": expected_hash, "status": "prepared",
            "conf_path": str(self.path), "metadata_path": str(metadata),
        }

        def attach(root, plan):
            self.path.write_bytes(rendered)
            return dict(plan, applied_conf_hash=expected_hash, status="applied")

        def restore(root, plan):
            self.path.write_bytes(self.original)
            return dict(plan, status="rolled_back")

        adapter.apply, adapter.rollback = attach, restore
        with patch.object(routing, "managed_panel_project", return_value=True), \
                patch.object(routing, "panel_helper", return_value=adapter), \
                patch.object(routing, "replace_external") as raw_write:
            state = self.apply_ready()
            self.assertEqual(state["panel_plan"]["status"], "applied")
            self.assertEqual(state["patched_hash"], expected_hash)
            routing.rollback(self.root, state)
            raw_write.assert_not_called()
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_panel_metadata_mounted_by_newapi_blocks_adapter_writes(self):
        state = self.prepare()
        metadata = self.external / "panel.json"
        metadata.write_text("{}", encoding="utf-8")
        state["panel_plan"] = {"status": "prepared", "conf_path": str(self.path),
                               "metadata_path": str(metadata)}
        state["protected"] = [str(metadata)]
        with patch.object(routing, "panel_helper") as adapter:
            with self.assertRaises(routing.RoutingError):
                routing.apply(self.root, self.values(), state)
        adapter.assert_not_called()
        self.assertEqual(metadata.read_text(encoding="utf-8"), "{}")
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_panel_rollback_error_preserves_recovery_plan_and_failed_state(self):
        state = self.prepare()
        metadata = self.external / "panel.json"
        metadata.write_text("{}", encoding="utf-8")
        state["panel_plan"] = {"status": "applied", "conf_path": str(self.path),
                               "metadata_path": str(metadata)}
        failed_plan = dict(state["panel_plan"], status="rollback_failed", recovery="preserved")
        error = RuntimeError("panel restoration failed")
        error.plan = failed_plan
        def fail(root, plan):
            raise error
        with patch.object(routing, "panel_helper", return_value=SimpleNamespace(rollback=fail)):
            with self.assertRaises(routing.RoutingError):
                routing.rollback(self.root, state)
        stored = routing.read_state(self.root)
        self.assertEqual(stored["status"], "rollback_failed")
        self.assertEqual(stored["panel_plan"], failed_plan)


if __name__ == "__main__":
    unittest.main()
