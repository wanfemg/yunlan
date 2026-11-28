"""Exercise the deployment entry point at its shell/Docker boundary."""
import os
from pathlib import Path
import shutil
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
BASH = shutil.which("bash")
if BASH is None and Path("C:/Program Files/Git/bin/bash.exe").is_file():
    BASH = "C:/Program Files/Git/bin/bash.exe"


@unittest.skipUnless(BASH, "Bash is required")
class DeployCLITests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="yunlan-deploy-cli-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root / "scripts").mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        shutil.copyfile(ROOT / "deploy.sh", self.root / "deploy.sh")
        shutil.copyfile(ROOT / "scripts" / "manage-install.sh", self.root / "scripts" / "manage-install.sh")
        (self.root / "install.sh").write_text("# fixture\n", encoding="utf-8")
        (self.root / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
        (self.root / ".env").write_text("APP_MODE=demo\n", encoding="utf-8")
        for name in ("configure-install.py", "verify-deployment.py", "deploy-diagnostics.py",
                     "prepare-compose.py", "migrate-compose.py", "check-panel-compose.py",
                     "probe-routing.py"):
            (self.root / "scripts" / name).write_text("# fixture\n", encoding="utf-8")
        self.log = self.root / "calls"
        self.fixture(
            "docker",
            """#!/usr/bin/env bash
printf 'docker %s\\n' "$*" >> "$FAKE_CALLS"
if [[ "$*" == "compose version" || "$*" == "info" ]]; then exit 0; fi
if [[ "$*" == "compose up --help" ]]; then
  printf 'up -d --build\\n'
  exit 0
fi
case " $* " in
  *" pull "*) exit "${FAKE_PULL_FAIL:-0}" ;;
  *" run "*) exit "${FAKE_INIT_FAIL:-0}" ;;
  *" --force-recreate login-probe "*) exit "${FAKE_RECREATE_FAIL:-0}" ;;
  *" up "*) exit "${FAKE_UP_FAIL:-0}" ;;
  *" port site-admin 18080 "*) printf '127.0.0.1:18080\\n' ;;
esac
""",
        )
        self.fixture(
            "python3",
            """#!/usr/bin/env bash
printf 'python3 %s\\n' "$*" >> "$FAKE_CALLS"
case "$1" in
  */configure-install.py)
    case " $* " in
      *" --read LOGIN_PROBE_ENABLED "*) printf '%s\\n' "${FAKE_PROBE_ENABLED:-false}" ;;
      *" --read APP_MODE "*) printf '%s\\n' "${FAKE_MODE:-demo}" ;;
      *" --read PROBE_AUTO_INJECT "*) printf '%s\\n' "${FAKE_PROBE_AUTO:-true}" ;;
    esac ;;
  */verify-deployment.py) exit "${FAKE_VERIFY_FAIL:-0}" ;;
  */deploy-diagnostics.py) printf 'fixture diagnostics\\n' >&2 ;;
  */prepare-compose.py)
    if [[ "${FAKE_PREPARE_FAIL:-0}" != 0 ]]; then exit "$FAKE_PREPARE_FAIL"; fi
    printf '%s/.yunlan.runtime.yaml\\n' "$3" ;;
  */migrate-compose.py) exit "${FAKE_MIGRATE_FAIL:-0}" ;;
  */check-panel-compose.py) exit "${FAKE_PANEL_FAIL:-0}" ;;
  */probe-routing.py)
    case "$5" in
      prepare) exit "${FAKE_ATTACH_FAIL:-0}" ;;
      apply) exit "${FAKE_APPLY_FAIL:-0}" ;;
      verify) exit "${FAKE_PROBE_VERIFY_FAIL:-0}" ;;
      rollback) exit "${FAKE_ROLLBACK_FAIL:-0}" ;;
    esac ;;
esac
""",
        )

    def fixture(self, name, content):
        path = self.bin / name
        path.write_text(content, encoding="utf-8", newline="\n")
        path.chmod(0o755)

    def deploy(self, *arguments, **overrides):
        environment = dict(os.environ)
        environment.update(
            FAKE_CALLS=str(self.log).replace("\\", "/"),
            YUNLAN_MANAGE_MENU="1",
        )
        environment.update(overrides)
        # The wrapper avoids platform PATH delimiters while using real Bash.
        command = (
            'fixture_bin="$1"; '
            'if command -v cygpath >/dev/null; then fixture_bin="$(cygpath -u "$fixture_bin")"; fi; '
            'export PATH="$fixture_bin:$PATH"; shift; bash "$@"'
        )
        result = subprocess.run(
            [BASH, "-c", command, "deploy-test", self.bin.as_posix(),
             (self.root / "deploy.sh").as_posix(), "--non-interactive", *arguments],
            env=environment, text=True, encoding="utf-8", errors="replace",
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20,
        )
        calls = self.log.read_text(encoding="utf-8") if self.log.exists() else ""
        return result, calls

    def test_old_compose_without_wait_flags_starts_and_verifies(self):
        result, calls = self.deploy()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn(" pull", calls)
        self.assertIn(" up -d --no-build", calls)
        self.assertIn("/verify-deployment.py", calls)
        self.assertNotIn("--wait", calls)
        self.assertNotIn(" build", calls)

    def test_explicit_source_build_does_not_pull_application_images(self):
        result, calls = self.deploy("--build")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn(" build", calls)
        self.assertNotIn(".yunlan.runtime.yaml pull\n", calls)

    def test_failed_image_pull_does_not_start_or_report_success(self):
        result, calls = self.deploy(FAKE_PULL_FAIL="17")
        self.assertEqual(result.returncode, 17, result.stdout)
        self.assertNotIn(" up ", calls)
        self.assertIn("/deploy-diagnostics.py", calls)
        self.assertNotIn("[部署成功]", result.stdout)

    def test_failed_container_start_reports_diagnostics(self):
        result, calls = self.deploy(FAKE_UP_FAIL="18")
        self.assertEqual(result.returncode, 18, result.stdout)
        self.assertIn("/deploy-diagnostics.py", calls)
        self.assertNotIn("[部署成功]", result.stdout)

    def test_failed_readiness_never_reports_deployment_success(self):
        result, calls = self.deploy(FAKE_VERIFY_FAIL="19")
        self.assertEqual(result.returncode, 19, result.stdout)
        self.assertIn("/verify-deployment.py", calls)
        self.assertIn("/deploy-diagnostics.py", calls)
        self.assertNotIn("[部署成功]", result.stdout)

    def test_network_overlay_never_reaches_container_file_labels(self):
        (self.root / ".yunlan.compose.yaml").write_text(
            '{"services":{"site-admin":{"networks":["default","newapi"]}},'
            '"networks":{"newapi":{"external":true}}}', encoding="utf-8",
        )
        result, calls = self.deploy(FAKE_PROBE_ENABLED="true")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("/prepare-compose.py", calls)
        self.assertIn("/migrate-compose.py", calls)
        for line in calls.splitlines():
            if not line.startswith("docker compose --project-name"):
                continue
            arguments = shlex.split(line)
            self.assertEqual(arguments.count("-f"), 1, line)
            compose_file = arguments[arguments.index("-f") + 1]
            if "initialize-data" in arguments:
                self.assertTrue(compose_file.endswith("/compose.yaml"), line)
                if "run" in arguments:
                    self.assertIn("--rm", arguments, line)
                    self.assertIn("--no-deps", arguments, line)
            else:
                self.assertTrue(compose_file.endswith("/.yunlan.runtime.yaml"), line)
            self.assertNotIn(",", compose_file)
        self.assertLess(calls.index("/migrate-compose.py"), calls.index(" up -d"))
        self.assertLess(calls.index(" run --rm --no-deps initialize-data"), calls.index(" up -d"))

    def test_failed_manifest_preparation_never_creates_containers(self):
        result, calls = self.deploy(FAKE_PREPARE_FAIL="20")
        self.assertEqual(result.returncode, 20, result.stdout)
        self.assertNotIn(" pull", calls)
        self.assertNotIn(" up ", calls)
        self.assertNotIn("[部署成功]", result.stdout)

    def test_failed_label_migration_never_starts_or_reports_success(self):
        result, calls = self.deploy(FAKE_MIGRATE_FAIL="21")
        self.assertEqual(result.returncode, 21, result.stdout)
        self.assertNotIn(" up ", calls)
        self.assertIn("/deploy-diagnostics.py", calls)
        self.assertNotIn("[部署成功]", result.stdout)

    def test_failed_panel_container_or_log_check_never_reports_success(self):
        result, calls = self.deploy(FAKE_PANEL_FAIL="22")
        self.assertEqual(result.returncode, 22, result.stdout)
        self.assertIn("/check-panel-compose.py", calls)
        self.assertIn("/deploy-diagnostics.py", calls)
        self.assertNotIn("[部署成功]", result.stdout)

    def test_failed_oneoff_initialization_never_starts_services(self):
        result, calls = self.deploy(FAKE_INIT_FAIL="23")
        self.assertEqual(result.returncode, 23, result.stdout)
        self.assertIn("run --rm --no-deps initialize-data", calls)
        self.assertNotIn(" up ", calls)
        self.assertIn("/deploy-diagnostics.py", calls)
        self.assertNotIn("[部署成功]", result.stdout)

    def test_failed_probe_auto_attach_never_reports_installation_success(self):
        result, calls = self.deploy(FAKE_ATTACH_FAIL="24")
        self.assertEqual(result.returncode, 24, result.stdout)
        self.assertIn("/probe-routing.py", calls)
        self.assertNotIn("[部署成功]", result.stdout)
        self.assertIn("--action rollback", calls)

    def test_live_probe_recreates_after_pinning_and_verifies_actual_entry(self):
        result, calls = self.deploy(FAKE_MODE="live", FAKE_PROBE_ENABLED="true")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertLess(calls.index("--action apply"), calls.index("--force-recreate login-probe"))
        self.assertLess(calls.index("--force-recreate login-probe"), calls.index("--action verify"))
        self.assertNotIn("--action rollback", calls)
        self.assertIn("已在外层入口验证自动注入", result.stdout)

    def test_explicit_newapi_selection_reaches_probe_planning(self):
        for arguments in (("--newapi-container", "new-api-second"), ("--newapi-container=new-api-second",)):
            with self.subTest(arguments=arguments):
                if self.log.exists():
                    self.log.unlink()
                result, calls = self.deploy(*arguments)
                self.assertEqual(result.returncode, 0, result.stdout)
                planning = next(line for line in calls.splitlines()
                                if "/probe-routing.py" in line and "--action prepare" in line)
                self.assertIn("new-api-second", planning)
                self.assertIn("--newapi-container", planning)

    def test_failed_probe_apply_restores_entry_and_preserves_original_error(self):
        result, calls = self.deploy(FAKE_APPLY_FAIL="25", FAKE_ROLLBACK_FAIL="99")
        self.assertEqual(result.returncode, 25, result.stdout)
        self.assertIn("--action rollback", calls)
        self.assertNotIn("--action verify", calls)
        self.assertNotIn("[部署成功]", result.stdout)

    def test_failed_probe_recreation_restores_original_entry(self):
        result, calls = self.deploy(
            FAKE_MODE="live", FAKE_PROBE_ENABLED="true", FAKE_RECREATE_FAIL="26",
        )
        self.assertEqual(result.returncode, 26, result.stdout)
        self.assertIn("--action apply", calls)
        self.assertIn("--action rollback", calls)
        self.assertNotIn("--action verify", calls)
        self.assertNotIn("[部署成功]", result.stdout)

    def test_failed_entry_verification_rolls_back_without_success(self):
        result, calls = self.deploy(FAKE_PROBE_VERIFY_FAIL="27")
        self.assertEqual(result.returncode, 27, result.stdout)
        self.assertLess(calls.index("--action verify"), calls.index("--action rollback"))
        self.assertNotIn("[部署成功]", result.stdout)

    def test_demo_and_manual_mode_do_not_force_recreate_probe(self):
        for mode, automatic in (("demo", "true"), ("live", "false")):
            with self.subTest(mode=mode, automatic=automatic):
                if self.log.exists():
                    self.log.unlink()
                result, calls = self.deploy(
                    FAKE_MODE=mode, FAKE_PROBE_AUTO=automatic, FAKE_PROBE_ENABLED="true",
                )
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertNotIn("--force-recreate login-probe", calls)
                self.assertNotIn("已在外层入口验证自动注入", result.stdout)

    def manage(self, operation, **overrides):
        environment = dict(os.environ)
        environment.update(
            FAKE_CALLS=self.log.as_posix(),
            FIXTURE_BIN=self.bin.as_posix(),
            FIXTURE_SCRIPT=(self.root / "scripts" / "manage-install.sh").as_posix(),
            FIXTURE_OPERATION=operation,
        )
        environment.update(overrides)
        command = (
            'if command -v cygpath >/dev/null; then FIXTURE_BIN="$(cygpath -u "$FIXTURE_BIN")"; fi; '
            'export PATH="$FIXTURE_BIN:$PATH"; source "$FIXTURE_SCRIPT"; '
            'case "$FIXTURE_OPERATION" in '
            'start) start_services ;; restart) restart_services ;; '
            'stop) build_compose_args existing && stop_services ;; '
            'status) build_compose_args existing && "${COMPOSE_ARGS[@]}" ps ;; esac'
        )
        result = subprocess.run(
            [BASH, "-c", command], env=environment, text=True, encoding="utf-8", errors="replace",
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20,
        )
        return result, self.log.read_text(encoding="utf-8") if self.log.exists() else ""

    def test_manage_status_never_plans_or_changes_ingress(self):
        (self.root / ".yunlan.runtime.yaml").write_text("services: {}\n", encoding="utf-8")
        result, calls = self.manage("status", FAKE_ATTACH_FAIL="30")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn(" ps", calls)
        self.assertNotIn("/probe-routing.py", calls)
        self.assertNotIn("/prepare-compose.py", calls)

    def test_manage_stop_restores_original_ingress_before_stopping(self):
        result, calls = self.manage("stop")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertNotIn("--action prepare", calls)
        self.assertLess(calls.index("--action rollback"), calls.index(" stop"))

    def test_manage_stop_does_not_stop_gateway_after_failed_restoration(self):
        result, calls = self.manage("stop", FAKE_ROLLBACK_FAIL="31")
        self.assertEqual(result.returncode, 31, result.stdout)
        self.assertNotIn(" stop", calls)

    def test_manage_failed_readiness_restores_preexisting_ingress(self):
        result, calls = self.manage("start", FAKE_VERIFY_FAIL="32")
        self.assertEqual(result.returncode, 32, result.stdout)
        self.assertIn("--action prepare", calls)
        self.assertIn("--action rollback", calls)
        self.assertNotIn("--action apply", calls)

    def test_manage_restart_verifies_loaded_probe_and_rolls_back_on_error(self):
        result, calls = self.manage(
            "restart", FAKE_MODE="live", FAKE_PROBE_ENABLED="true", FAKE_PROBE_VERIFY_FAIL="33",
        )
        self.assertEqual(result.returncode, 33, result.stdout)
        self.assertIn(" restart", calls)
        self.assertLess(calls.index("--action apply"), calls.index("--force-recreate login-probe"))
        self.assertLess(calls.index("--action verify"), calls.index("--action rollback"))


if __name__ == "__main__":
    unittest.main()
