"""Exercise the local aaPanel boundary using its inspected metadata shape."""
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
SPEC = importlib.util.spec_from_file_location("probe_panel", SCRIPTS / "probe-panel.py")
panel = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = panel
SPEC.loader.exec_module(panel)


def binding(scope, **overrides):
    value = {
        "enabled": False, "bind_type": "", "source_module": "", "source_id": "",
        "source_name": "", "source_user": "", "bind_scope": scope, "bind_status": "",
        "created_at": "", "updated_at": "", "extra": {},
    }
    value.update(overrides)
    return value


def route():
    return {
        "proxy_type": "http", "proxy_path": "/", "proxy_pass": "http://new-api:3000",
        "proxy_host": "$http_host", "keepuri": 1, "remark": "",
        "timeout": {"proxy_connect_timeout": "60", "proxy_send_timeout": "600",
                    "proxy_read_timeout": "600", "timeout_conf": "original derived timeout"},
        "websocket": {"websocket_status": True, "websocket_conf": "original websocket"},
        "rewritedir": [{"dir1": "", "dir2": ""}], "custom_conf": "proxy_buffering off;",
        "source_binding": binding("proxy_info", enabled=True, source_id="owned-source"),
        "proxy_cache": {"cache_status": False}, "ip_limit": {"ip_black": [], "ip_white": []},
        "proxy_conf": "original derived route", "template_proxy_conf": "original template",
    }


def nginx():
    return (
        "server {\n listen 80;\n server_name api.example.com;\n"
        " location ^~ / {\n  proxy_pass http://new-api:3000;\n"
        "  proxy_set_header Host $http_host;\n"
        "  proxy_set_header X-Real-IP $remote_addr;\n"
        "  proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
        "  proxy_buffering off;\n }\n"
        " location /v1/ { proxy_pass http://models:3000; }\n}\n"
    ).encode()


class PanelBoundaryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="yunlan-panel-adapter-")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.root = self.base / "yunlan"
        self.root.mkdir()
        self.panel_root = self.base / "panel"
        self.panel_sites = self.base / "proxy_project/sites"
        self.site_name = "api.example.com"
        self.conf = self.panel_root / "vhost/nginx" / (self.site_name + ".conf")
        self.metadata = self.panel_sites / self.site_name / (self.site_name + ".json")
        self.original_document = {
            "site_name": self.site_name, "domain_list": ["api.example.com"],
            "ssl_info": {"ssl_status": False}, "websocket": {"websocket_status": True},
            "proxy_info": [route(), {"proxy_path": "/v1/", "proxy_pass": "http://models:3000"}],
            "server_block": "original server content", "source_binding": binding("project"),
        }
        for path in (self.conf, self.metadata, self.panel_root / panel.MODULE_PATH,
                     self.panel_root / "class/public/__init__.py"):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("# fixture\n", encoding="utf-8")
        self.conf.write_bytes(nginx())
        self.metadata.write_text(json.dumps(self.original_document), encoding="utf-8")
        self.addCleanup(patch.stopall)
        patch.object(panel, "PANEL_ROOT", self.panel_root).start()
        patch.object(panel, "PANEL_SITES", self.panel_sites).start()
        patch.object(panel, "panel_interpreter", return_value=sys.executable).start()
        self.inspect = patch.object(panel, "inspect_panel", autospec=True).start()

    def prepare(self):
        return panel.prepare(self.root, self.conf, "http://new-api:3000", "http://127.0.0.1:18081")

    def api(self, plan, target, conf_hash, metadata_hash, custom):
        self.assertEqual(panel.digest(self.conf.read_bytes()), conf_hash)
        self.assertEqual(panel.digest(self.metadata.read_bytes()), metadata_hash)
        current = json.loads(self.metadata.read_text(encoding="utf-8"))
        _index, before = panel.root_route(current)
        content = self.conf.read_bytes()
        if target == plan["replacement_proxy"]:
            content = panel.changed_configuration(
                content, before["proxy_pass"], target,
                "\n        proxy_set_header X-Forwarded-Proto $scheme;\n    ",
            )
        else:
            content = nginx()
        current = panel.changed_metadata(current, target, custom)
        current["proxy_info"][0]["proxy_conf"] = "rendered " + target
        self.conf.write_bytes(content)
        self.metadata.write_text(json.dumps(current), encoding="utf-8")

    def test_prepare_preserves_external_files_and_saves_private_backups(self):
        before = self.conf.read_bytes(), self.metadata.read_bytes()
        plan = self.prepare()
        self.assertEqual(before, (self.conf.read_bytes(), self.metadata.read_bytes()))
        self.assertEqual(plan["status"], "prepared")
        self.assertTrue((self.root / plan["backup"] / "nginx.conf").is_file())
        self.assertIn("X-Forwarded-Proto $scheme;", plan["replacement_custom_conf"])
        self.assertTrue(plan["replacement_custom_conf"].startswith("proxy_buffering off;"))
        self.inspect.assert_called_once()

    def test_failed_inspection_prevents_backups_and_all_external_updates(self):
        before = self.conf.read_bytes(), self.metadata.read_bytes()
        self.inspect.side_effect = panel.PanelError("installed model is incompatible")
        with patch.object(panel, "invoke_panel") as invoke, self.assertRaises(panel.PanelError):
            self.prepare()
        invoke.assert_not_called()
        self.assertEqual(before, (self.conf.read_bytes(), self.metadata.read_bytes()))
        self.assertFalse((self.root / panel.BACKUP_DIRECTORY).exists())

    def inspection_model(self):
        model = SimpleNamespace(
            read_json_conf=lambda request: {"status": 0, "message": copy.deepcopy(self.original_document)},
            set_url_proxy=lambda request: self.fail("Inspection must not update the proxy"),
            set_url_custom_conf=lambda request: self.fail("Inspection must not update custom settings"),
        )
        def generate(request):
            request.site_conf = nginx().decode()
        model.generate_config = generate
        return model

    def inspect_direct(self, model):
        with patch.object(panel, "installed_model", return_value=(
            SimpleNamespace(dict_obj=SimpleNamespace), model, self.conf, self.metadata,
        )):
            panel.internal_inspect({"site_name": self.site_name, "needs_custom_update": True})

    def test_inspection_reads_and_renders_without_calling_write_apis(self):
        before = self.conf.read_bytes(), self.metadata.read_bytes()
        self.inspect_direct(self.inspection_model())
        self.assertEqual(before, (self.conf.read_bytes(), self.metadata.read_bytes()))

    def test_inspection_rejects_source_binding_normalization_before_write(self):
        model = self.inspection_model()
        changed = copy.deepcopy(self.original_document)
        changed["proxy_info"][0]["source_binding"]["bind_scope"] = "changed"
        model.read_json_conf = lambda request: {"status": 0, "message": changed}
        with self.assertRaises(panel.PanelError):
            self.inspect_direct(model)

    def test_inspection_rejects_generator_metadata_normalization_before_write(self):
        model = self.inspection_model()
        def generate(request):
            request.site_conf = nginx().decode()
            request.proxy_json_conf["newly_normalized_field"] = True
        model.generate_config = generate
        with self.assertRaises(panel.PanelError):
            self.inspect_direct(model)

    def test_inspection_rejects_generator_rewrites_before_write(self):
        model = self.inspection_model()
        model.generate_config = lambda request: setattr(
            request, "site_conf", nginx().decode().replace("proxy_buffering off;", "proxy_buffering on;"),
        )
        with self.assertRaises(panel.PanelError):
            self.inspect_direct(model)

    def test_inspection_rejects_missing_custom_api_before_changing_target(self):
        model = self.inspection_model()
        del model.set_url_custom_conf
        with self.assertRaises(panel.PanelError):
            self.inspect_direct(model)

    def test_api_text_normalization_is_rejected_before_inspection_or_writes(self):
        for key, value in (
            ("custom_conf", "proxy_buffering off;\n"), ("remark", "keep & preserve"),
            ("remark", " padded "), ("keepuri", "1"), ("proxy_host", " $host"),
        ):
            with self.subTest(key=key, value=value):
                metadata = copy.deepcopy(self.original_document)
                metadata["proxy_info"][0][key] = value
                self.metadata.write_text(json.dumps(metadata), encoding="utf-8")
                self.inspect.reset_mock()
                with self.assertRaises(panel.PanelError):
                    self.prepare()
                self.inspect.assert_not_called()

    def test_apply_and_rollback_only_change_root_target_and_missing_safe_headers(self):
        plan = self.prepare()
        with patch.object(panel, "invoke_panel", side_effect=self.api):
            applied = panel.apply(self.root, plan)
            self.assertEqual(applied["status"], "applied")
            changed = json.loads(self.metadata.read_text())
            expected = panel.changed_metadata(
                self.original_document, plan["replacement_proxy"], plan["replacement_custom_conf"],
            )
            self.assertTrue(panel.metadata_matches(changed, expected))
            self.assertEqual(changed["proxy_info"][0]["source_binding"], route()["source_binding"])
            self.assertEqual(changed["proxy_info"][1], self.original_document["proxy_info"][1])
            restored = panel.rollback(self.root, applied)
        self.assertEqual(restored["status"], "rolled_back")
        self.assertEqual(self.conf.read_bytes(), nginx())
        self.assertTrue(panel.metadata_matches(json.loads(self.metadata.read_text()), self.original_document))

    def test_idempotent_apply_does_not_call_model_again(self):
        plan = self.prepare()
        with patch.object(panel, "invoke_panel", side_effect=self.api) as invoke:
            plan = panel.apply(self.root, plan)
            again = panel.apply(self.root, plan)
        self.assertEqual(again["status"], "applied")
        self.assertEqual(invoke.call_count, 1)

    def test_independent_config_edit_prevents_apply(self):
        plan = self.prepare()
        self.conf.write_bytes(self.conf.read_bytes() + b"# manual edit\n")
        with patch.object(panel, "invoke_panel") as invoke, self.assertRaises(panel.PanelError):
            panel.apply(self.root, plan)
        invoke.assert_not_called()

    def test_independent_metadata_edit_prevents_rollback(self):
        plan = self.prepare()
        with patch.object(panel, "invoke_panel", side_effect=self.api):
            plan = panel.apply(self.root, plan)
        value = json.loads(self.metadata.read_text())
        value["proxy_info"][1]["proxy_pass"] = "http://independent:9000"
        self.metadata.write_text(json.dumps(value))
        with patch.object(panel, "invoke_panel") as invoke, self.assertRaises(panel.PanelError):
            panel.rollback(self.root, plan)
        invoke.assert_not_called()

    def test_unrelated_metadata_changed_by_model_is_rejected(self):
        plan = self.prepare()
        def changed(*args):
            self.api(*args)
            value = json.loads(self.metadata.read_text())
            value["server_block"] = "unrelated new content"
            self.metadata.write_text(json.dumps(value))
        with patch.object(panel, "invoke_panel", side_effect=changed), self.assertRaises(panel.PanelError) as caught:
            panel.apply(self.root, plan)
        self.assertEqual(caught.exception.plan["status"], "rollback_failed")

    def test_failure_after_target_update_restores_through_same_panel_api(self):
        plan = self.prepare()
        calls = []
        def partial(updated, target, conf_hash, metadata_hash, custom):
            calls.append(target)
            if len(calls) == 1:
                value = json.loads(self.metadata.read_text())
                self.conf.write_bytes(panel.changed_configuration(
                    self.conf.read_bytes(), value["proxy_info"][0]["proxy_pass"], target,
                ))
                self.metadata.write_text(json.dumps(panel.changed_metadata(value, target)))
                raise panel.PanelError("custom configuration update failed")
            self.api(updated, target, conf_hash, metadata_hash, custom)
        with patch.object(panel, "invoke_panel", side_effect=partial), self.assertRaises(panel.PanelError) as caught:
            panel.apply(self.root, plan)
        self.assertEqual(caught.exception.plan["status"], "rolled_back")
        self.assertEqual(calls, [plan["replacement_proxy"], plan["original_proxy"]])
        self.assertEqual(self.conf.read_bytes(), nginx())
        self.assertTrue(panel.metadata_matches(json.loads(self.metadata.read_text()), self.original_document))

    def test_unexpected_exception_after_write_still_restores_and_reports_recovery(self):
        plan = self.prepare()
        calls = []
        def failed(*arguments):
            calls.append(arguments[1])
            self.api(*arguments)
            if len(calls) == 1:
                raise OSError("unexpected post-write file error")
        with patch.object(panel, "invoke_panel", side_effect=failed), self.assertRaises(panel.PanelError) as caught:
            panel.apply(self.root, plan)
        self.assertEqual(caught.exception.plan["status"], "rolled_back")
        self.assertEqual(self.conf.read_bytes(), nginx())

    def test_failed_recovery_reports_rollback_failed_even_when_files_are_invalid(self):
        plan = self.prepare()
        def failed(*arguments):
            self.api(*arguments)
            self.metadata.write_text("{invalid json", encoding="utf-8")
            raise OSError("post-write file error")
        with patch.object(panel, "invoke_panel", side_effect=failed), self.assertRaises(panel.PanelError) as caught:
            panel.apply(self.root, plan)
        self.assertEqual(caught.exception.plan["status"], "rollback_failed")

    def test_no_write_failure_reports_an_already_restored_route(self):
        plan = self.prepare()
        with patch.object(panel, "invoke_panel", side_effect=panel.PanelError("no change")), \
                self.assertRaises(panel.PanelError) as caught:
            panel.apply(self.root, plan)
        self.assertEqual(caught.exception.plan["status"], "rolled_back")
        self.assertEqual(self.conf.read_bytes(), nginx())

    def test_rollback_is_idempotent_after_panel_whitespace_regeneration(self):
        plan = self.prepare()
        with patch.object(panel, "invoke_panel", side_effect=self.api):
            plan = panel.apply(self.root, plan)
            plan = panel.rollback(self.root, plan)
        self.conf.write_bytes(nginx().replace(b" location", b"  location"))
        with patch.object(panel, "invoke_panel") as invoke:
            restored = panel.rollback(self.root, plan)
        self.assertEqual(restored["status"], "rolled_back")
        invoke.assert_not_called()

    def test_https_transport_is_rejected_before_any_panel_write(self):
        with patch.object(panel, "invoke_panel") as invoke, self.assertRaises(panel.PanelError):
            panel.prepare(self.root, self.conf, "https://new-api:3000", "http://127.0.0.1:18081")
        invoke.assert_not_called()

    def test_missing_module_or_companion_prevents_constructor(self):
        (self.panel_root / panel.MODULE_PATH).unlink()
        with patch.object(panel, "invoke_panel") as invoke, self.assertRaises(panel.PanelError):
            self.prepare()
        invoke.assert_not_called()

    def test_unknown_route_or_root_rewrite_is_rejected(self):
        value = copy.deepcopy(self.original_document)
        value["proxy_info"][0]["keepuri"] = 0
        self.metadata.write_text(json.dumps(value))
        with self.assertRaises(panel.PanelError):
            self.prepare()

    def test_duplicate_root_route_is_rejected(self):
        value = copy.deepcopy(self.original_document)
        value["proxy_info"].append(route())
        self.metadata.write_text(json.dumps(value))
        with self.assertRaises(panel.PanelError):
            self.prepare()

    def test_request_preserves_timeout_strings_and_rewrite_list(self):
        value = route()
        result = panel.parameters(value, "http://127.0.0.1:18081")
        self.assertEqual(result["proxy_connect_timeout"], "60")
        self.assertEqual(json.loads(result["rewritedir"]), value["rewritedir"])
        self.assertNotIn("source_id", result)
        self.assertNotIn("unbind_source", result)

    def test_subprocess_uses_stdin_and_suppresses_raw_failure(self):
        plan = self.prepare()
        failed = subprocess.CompletedProcess([], 1, "private-token-value", "private-password")
        with patch.object(panel.subprocess, "run", return_value=failed) as run:
            with self.assertRaises(panel.PanelError) as caught:
                panel.invoke_panel(plan, "http://127.0.0.1:18081", "a", "b", "private-custom-value")
        self.assertNotIn("private", str(caught.exception))
        self.assertNotIn("private-custom-value", " ".join(run.call_args.args[0]))
        self.assertIn("private-custom-value", run.call_args.kwargs["input"])

    def test_old_upstream_rollback_origin_can_be_a_container_hostname(self):
        self.assertEqual(panel.origin("http://new-api:3000"), ("http", "new-api", 3000))
        with self.assertRaises(panel.PanelError):
            panel.origin("http://new-api:3000", loopback=True)


if __name__ == "__main__":
    unittest.main()
