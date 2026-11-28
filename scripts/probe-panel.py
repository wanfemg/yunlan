#!/usr/bin/env python3
"""Update one aaPanel proxy route through the installed panel model."""
from __future__ import annotations

import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys


PANEL_ROOT = Path("/www/server/panel")
PANEL_SITES = Path("/www/server/proxy_project/sites")
MAX_BYTES = 2 * 1024 * 1024
BACKUP_DIRECTORY = Path(".runtime/probe-panel")
MODULE_PATH = Path("mod/project/proxy/comMod.py")


class PanelError(Exception):
    def __init__(self, message, plan=None):
        super().__init__(message)
        self.plan = plan


def digest(content):
    return hashlib.sha256(content).hexdigest()


def no_symlinks(path):
    if any(item.is_symlink() for item in [path, *path.parents]):
        raise PanelError("Panel proxy paths must not contain symbolic links.")


def checked_bytes(path):
    no_symlinks(path)
    if not path.is_file() or path.stat().st_size > MAX_BYTES:
        raise PanelError("A required panel proxy file is missing or invalid.")
    return path.read_bytes()


def document(content):
    try:
        value = json.loads(content)
    except (ValueError, UnicodeError):
        raise PanelError("Panel proxy metadata is invalid.") from None
    if not isinstance(value, dict):
        raise PanelError("Panel proxy metadata is invalid.")
    return value


def load_module(path, name):
    specification = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(specification)
    sys.modules[name] = module
    specification.loader.exec_module(module)
    return module


def origin(value, *, loopback=False):
    from urllib.parse import urlsplit
    import ipaddress

    try:
        parsed = urlsplit(value)
        if (parsed.scheme not in ("http", "https") or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment
                or any(item in value for item in ("\0", "\n", "\r", "$"))):
            raise ValueError
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if not 1 <= port <= 65535:
            raise ValueError
        if loopback and not ipaddress.ip_address(parsed.hostname).is_loopback:
            raise ValueError
        host = parsed.hostname.lower()
        if host == "localhost":
            host = "127.0.0.1"
        return parsed.scheme, host, port
    except (ValueError, TypeError):
        raise PanelError("Panel proxy origins must be literal, credential-free root URLs.") from None


def paths_for_site(site_name):
    if not isinstance(site_name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,199}", site_name):
        raise PanelError("The panel site name is invalid.")
    return (
        PANEL_ROOT / "vhost/nginx" / (site_name + ".conf"),
        PANEL_SITES / site_name / (site_name + ".json"),
    )


def is_managed(conf_path):
    path = Path(conf_path)
    if "/proxy_project/" in str(path).replace("\\", "/"):
        return True
    name = path.stem
    return (PANEL_SITES / name / (name + ".json")).exists()


def panel_interpreter():
    for name in ("python3", "python"):
        candidate = PANEL_ROOT / "pyenv/bin" / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            resolved = candidate.resolve()
            try:
                resolved.relative_to((PANEL_ROOT / "pyenv").resolve())
            except ValueError:
                raise PanelError("The panel Python runtime points outside its installed environment.") from None
            return str(resolved)
    raise PanelError("The installed panel Python runtime could not be verified.")


def precheck(site_name):
    conf, metadata = paths_for_site(site_name)
    checked_bytes(conf)
    checked_bytes(metadata)
    checked_bytes(PANEL_ROOT / MODULE_PATH)
    checked_bytes(PANEL_ROOT / "class/public/__init__.py")
    return conf, metadata


def root_route(metadata):
    routes = metadata.get("proxy_info")
    if not isinstance(routes, list):
        raise PanelError("The panel proxy route list is invalid.")
    matched = [(index, route) for index, route in enumerate(routes)
               if isinstance(route, dict) and route.get("proxy_path") == "/"]
    if len(matched) != 1:
        raise PanelError("The panel must contain exactly one root proxy route.")
    return matched[0]


def parameters(route, target):
    """Pass back every field the installed set_url_proxy method overwrites."""
    if route.get("proxy_type") != "http" or str(route.get("keepuri")) != "1":
        raise PanelError("The panel root route must be an HTTP proxy preserving its URI.")
    if not isinstance(route.get("proxy_host"), str) or not route["proxy_host"]:
        raise PanelError("The panel proxy Host setting is invalid.")
    if not isinstance(route.get("remark", ""), str):
        raise PanelError("The panel route remark is invalid.")
    timeouts = route.get("timeout")
    websocket = route.get("websocket")
    if not isinstance(timeouts, dict) or not isinstance(websocket, dict):
        raise PanelError("The panel route settings are incomplete.")
    enabled = websocket.get("websocket_status")
    if not isinstance(enabled, bool):
        raise PanelError("The panel route WebSocket setting is invalid.")
    rewrite = route.get("rewritedir", [{"dir1": "", "dir2": ""}])
    if not isinstance(rewrite, list):
        raise PanelError("The panel route rewrite settings are invalid.")
    result = {
        "proxy_path": "/", "proxy_pass": target.rstrip("/"),
        "proxy_host": route["proxy_host"], "proxy_type": "http",
        "remark": route.get("remark", ""), "websocket": 1 if enabled else 0,
        "keepuri": 1, "rewritedir": json.dumps(rewrite, ensure_ascii=False),
    }
    for key in ("proxy_connect_timeout", "proxy_send_timeout", "proxy_read_timeout"):
        value = timeouts.get(key)
        if (not isinstance(value, str) or not value.isascii() or not value.isdecimal()
                or not 0 < int(value) <= 864000):
            raise PanelError("Panel proxy timeouts must use supported integer-second strings.")
        result[key] = value
    return result


def preserved_route(route):
    """Reject source values which the panel's validators would rewrite."""
    if (type(route.get("keepuri")) is not int or route["keepuri"] != 1
            or "rewritedir" not in route or "remark" not in route or "custom_conf" not in route):
        raise PanelError("The panel route needs stable source fields before automatic integration.")
    for key in ("proxy_path", "proxy_pass", "proxy_type", "proxy_host", "remark", "custom_conf"):
        value = route.get(key)
        if not isinstance(value, str) or value != value.strip():
            raise PanelError("Panel route text would be normalized by its API; no update was made.")
    if route["proxy_pass"] != route["proxy_pass"].rstrip("/") or any(
        value in route["remark"] for value in ("&", "<", ">", '"', "'")
    ):
        raise PanelError("Panel route text would be escaped or normalized by its API; no update was made.")


def changed_metadata(original, target, custom_conf=None):
    value = copy.deepcopy(original)
    index, _route = root_route(value)
    value["proxy_info"][index]["proxy_pass"] = target.rstrip("/")
    if custom_conf is not None:
        value["proxy_info"][index]["custom_conf"] = custom_conf
    return value


def nginx_helper():
    return load_module(Path(__file__).with_name("probe-routing.py"), "_yunlan_panel_nginx")


def selected_location(content, old):
    helper = nginx_helper()
    text = content.decode("utf-8")
    candidates = []
    for server in helper.server_blocks(helper.parse_nginx(text)):
        for location in helper.children(server, "location"):
            if location.arguments not in (["/"], ["^~", "/"]):
                continue
            passes = helper.children(location, "proxy_pass")
            if len(passes) == 1 and len(passes[0].arguments) == 1:
                token = passes[0].tokens[1]
                if origin(token.value) == origin(old):
                    candidates.append((location, token))
    if len(candidates) != 1:
        raise PanelError("The generated panel root proxy could not be matched uniquely.")
    return helper, candidates[0][0], candidates[0][1]


def changed_configuration(content, old, new, insertion=""):
    _helper, location, token = selected_location(content, old)
    text = content.decode("utf-8")
    quote = text[token.start:token.start + 1]
    quote = quote if quote in ("'", '"') else ""
    if insertion:
        text = text[:location.close] + insertion + text[location.close:]
    return (text[:token.start] + quote + new.rstrip("/") + quote + text[token.end:]).encode("utf-8")


def canonical_configuration(content):
    helper = load_module(Path(__file__).with_name("probe-routing.py"), "_yunlan_panel_nginx")
    def encode(nodes):
        result = []
        for node in nodes:
            nested = encode(node.children)
            if node.name == "location" and node.arguments in (["/"], ["^~", "/"]):
                headers = sorted(item for item in nested if item[0][0] == "proxy_set_header")
                nested = [item for item in nested if item[0][0] != "proxy_set_header"] + headers
            result.append(([token.value for token in node.tokens], nested, node.block))
        return result
    return digest(json.dumps(encode(helper.parse_nginx(content.decode("utf-8"))),
                             sort_keys=True, separators=(",", ":")).encode("utf-8"))


def metadata_matches(actual, expected):
    actual = copy.deepcopy(actual)
    expected = copy.deepcopy(expected)
    index, _route = root_route(expected)
    actual_index, _actual_route = root_route(actual)
    if index != actual_index:
        return False
    # This is a rendered projection; every source field remains exact.
    actual["proxy_info"][index].pop("proxy_conf", None)
    expected["proxy_info"][index].pop("proxy_conf", None)
    return actual == expected


def save_backup(root, conf, metadata):
    root = Path(root).resolve()
    directory = root / BACKUP_DIRECTORY / digest(conf + b"\0" + metadata)
    no_symlinks(directory)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    helper = load_module(Path(__file__).with_name("configure-install.py"), "_yunlan_panel_config")
    for name, content in (("nginx.conf", conf), ("metadata.json", metadata)):
        path = directory / name
        no_symlinks(path)
        if path.exists():
            if checked_bytes(path) != content:
                raise PanelError("An existing panel proxy backup failed verification.")
        else:
            helper.atomic_write(path, content.decode("utf-8"))
    return str(directory.relative_to(root))


def backup_bytes(root, plan):
    directory = Path(root).resolve() / plan["backup"]
    no_symlinks(directory)
    try:
        directory.resolve().relative_to((Path(root).resolve() / BACKUP_DIRECTORY).resolve())
    except ValueError:
        raise PanelError("The panel proxy backup path is invalid.") from None
    conf, metadata = checked_bytes(directory / "nginx.conf"), checked_bytes(directory / "metadata.json")
    if digest(conf) != plan.get("original_conf_hash") or digest(metadata) != plan.get("original_metadata_hash"):
        raise PanelError("The original panel proxy backup failed verification.")
    return conf, metadata


def prepare(root, conf_path, original_proxy, replacement_proxy):
    if origin(original_proxy)[0] != "http":
        raise PanelError("Automatic panel routing requires a direct HTTP upstream; public entry HTTPS is supported.")
    origin(replacement_proxy, loopback=True)
    conf_path = Path(conf_path)
    no_symlinks(conf_path)
    site_name = conf_path.stem
    expected, metadata_path = precheck(site_name)
    if conf_path.resolve() != expected.resolve():
        raise PanelError("The selected config is not the panel site's generated config.")
    interpreter = panel_interpreter()
    conf, raw_metadata = checked_bytes(expected), checked_bytes(metadata_path)
    metadata = document(raw_metadata)
    _index, route = root_route(metadata)
    if origin(route.get("proxy_pass", "")) != origin(original_proxy):
        raise PanelError("The panel metadata and selected Nginx upstream disagree.")
    parameters(route, replacement_proxy)
    preserved_route(route)
    helper, location, _token = selected_location(conf, original_proxy)
    insertion = helper.required_headers(location)
    custom_conf = route.get("custom_conf", "")
    if not isinstance(custom_conf, str):
        raise PanelError("The panel route custom configuration is invalid.")
    additions = insertion.strip()
    replacement_custom = custom_conf + ("\n" if custom_conf and additions else "") + additions
    patched = changed_configuration(conf, original_proxy, replacement_proxy, insertion)
    plan = {
        "version": 1, "site_name": site_name, "conf_path": str(expected),
        "metadata_path": str(metadata_path), "interpreter": interpreter,
        "original_proxy": route["proxy_pass"], "replacement_proxy": replacement_proxy.rstrip("/"),
        "replacement_custom_conf": replacement_custom,
        "original_conf_hash": digest(conf), "original_metadata_hash": digest(raw_metadata),
        "expected_conf_hash": digest(patched), "expected_conf_canonical": canonical_configuration(patched),
        "status": "prepared",
    }
    inspect_panel(plan)
    plan["backup"] = save_backup(root, conf, raw_metadata)
    return plan


def panel_request(plan, payload, action):
    try:
        result = subprocess.run(
            [plan["interpreter"], str(Path(__file__).resolve()), action],
            input=json.dumps(payload), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace", timeout=45, check=False,
            cwd=str(PANEL_ROOT),
        )
        response = json.loads(result.stdout)
        if result.returncode or response != {"ok": True}:
            raise ValueError
    except (OSError, ValueError, subprocess.TimeoutExpired):
        raise PanelError("The local panel proxy update did not complete successfully.") from None


def inspect_panel(plan):
    metadata = document(checked_bytes(Path(plan["metadata_path"])))
    _index, route = root_route(metadata)
    panel_request(plan, {
        "site_name": plan["site_name"],
        "expected_conf_hash": plan["original_conf_hash"],
        "expected_metadata_hash": plan["original_metadata_hash"],
        "needs_custom_update": plan["replacement_custom_conf"] != route["custom_conf"],
    }, "--internal-inspect")


def invoke_panel(plan, target, expected_conf_hash, expected_metadata_hash, custom_conf):
    panel_request(plan, {
        "site_name": plan["site_name"], "target": target,
        "expected_conf_hash": expected_conf_hash,
        "expected_metadata_hash": expected_metadata_hash,
        "custom_conf": custom_conf,
    }, "--internal-api")


def current_files(plan):
    conf_path, metadata_path = precheck(plan["site_name"])
    if str(conf_path) != plan.get("conf_path") or str(metadata_path) != plan.get("metadata_path"):
        raise PanelError("The stored panel proxy file paths are invalid.")
    if plan.get("interpreter") != panel_interpreter():
        raise PanelError("The stored panel Python runtime is no longer valid.")
    return checked_bytes(conf_path), checked_bytes(metadata_path)


def recover_partial(root, plan):
    original_conf, original_metadata = backup_bytes(root, plan)
    current_conf, current_metadata = current_files(plan)
    original = document(original_metadata)
    _index, route = root_route(original)
    current = document(current_metadata)
    for target in (plan["original_proxy"], plan["replacement_proxy"]):
        for custom in (route.get("custom_conf", ""), plan["replacement_custom_conf"]):
            expected = changed_metadata(original, target, custom)
            if not metadata_matches(current, expected):
                continue
            additions = ""
            if custom != route.get("custom_conf", ""):
                prefix = route.get("custom_conf", "")
                additions = "\n" + custom[len(prefix):].strip() + "\n"
            expected_conf = changed_configuration(original_conf, plan["original_proxy"], target, additions)
            if canonical_configuration(current_conf) != canonical_configuration(expected_conf):
                continue
            invoke_panel(plan, plan["original_proxy"], digest(current_conf), digest(current_metadata),
                         route.get("custom_conf", ""))
            restored_conf, restored_metadata = current_files(plan)
            if (canonical_configuration(restored_conf) == canonical_configuration(original_conf)
                    and metadata_matches(document(restored_metadata), original)):
                return dict(plan, status="rolled_back")
    raise PanelError("The panel update could not be restored without overwriting independent changes.",
                     dict(plan, status="rollback_failed"))


def rollback(root, plan):
    original_conf, original_metadata = backup_bytes(root, plan)
    current_conf, current_metadata = current_files(plan)
    original = document(original_metadata)
    if (canonical_configuration(current_conf) == canonical_configuration(original_conf)
            and metadata_matches(document(current_metadata), original)):
        return dict(plan, status="rolled_back")
    expected = changed_metadata(original, plan["replacement_proxy"], plan["replacement_custom_conf"])
    if (not metadata_matches(document(current_metadata), expected)
            or canonical_configuration(current_conf) != plan.get("expected_conf_canonical")
            or plan.get("applied_conf_hash") and digest(current_conf) != plan["applied_conf_hash"]
            or plan.get("applied_metadata_hash") and digest(current_metadata) != plan["applied_metadata_hash"]):
        raise PanelError("The panel proxy changed independently; rollback did not overwrite it.")
    _index, route = root_route(original)
    try:
        invoke_panel(plan, plan["original_proxy"], digest(current_conf), digest(current_metadata),
                     route.get("custom_conf", ""))
        restored_conf, restored_metadata = current_files(plan)
        if (canonical_configuration(restored_conf) != canonical_configuration(original_conf)
                or not metadata_matches(document(restored_metadata), original)):
            raise PanelError("The local panel rollback did not restore the original proxy configuration.")
    except Exception:
        try:
            return recover_partial(root, plan)
        except Exception:
            raise PanelError("The local panel rollback was not verified.",
                             dict(plan, status="rollback_failed")) from None
    return dict(plan, status="rolled_back")


def apply(root, plan):
    original_conf, original_metadata = backup_bytes(root, plan)
    current_conf, current_metadata = current_files(plan)
    original = document(original_metadata)
    expected = changed_metadata(original, plan["replacement_proxy"], plan["replacement_custom_conf"])
    if (canonical_configuration(current_conf) == plan.get("expected_conf_canonical")
            and metadata_matches(document(current_metadata), expected)):
        return dict(plan, status="applied", applied_conf_hash=digest(current_conf),
                    applied_metadata_hash=digest(current_metadata))
    if current_conf != original_conf or digest(current_metadata) != plan.get("original_metadata_hash"):
        raise PanelError("The panel proxy changed after planning; no update was made.")
    try:
        invoke_panel(plan, plan["replacement_proxy"], digest(current_conf), digest(current_metadata),
                     plan["replacement_custom_conf"])
        changed_conf, changed_json = current_files(plan)
        if (canonical_configuration(changed_conf) != plan.get("expected_conf_canonical")
                or not metadata_matches(document(changed_json), expected)):
            raise PanelError("The panel changed fields beyond the selected upstream; verification failed.")
    except Exception:
        try:
            failed_conf, failed_metadata = current_files(plan)
            if failed_conf == original_conf and metadata_matches(document(failed_metadata), original):
                raise PanelError("The panel update failed before changing the selected route.",
                                 dict(plan, status="rolled_back"))
            recovered = recover_partial(root, plan)
        except Exception as error:
            if isinstance(error, PanelError) and error.plan and error.plan.get("status") == "rolled_back":
                raise
            raise PanelError("The panel update failed and automatic recovery was not verified.",
                             dict(plan, status="rollback_failed")) from None
        raise PanelError("The panel update failed and its managed changes were rolled back.", recovered) from None
    return dict(plan, status="applied", applied_conf_hash=digest(changed_conf),
                applied_metadata_hash=digest(changed_json))


def installed_model(payload):
    site_name = payload["site_name"]
    conf_path, metadata_path = precheck(site_name)
    if (digest(checked_bytes(conf_path)) != payload["expected_conf_hash"]
            or digest(checked_bytes(metadata_path)) != payload["expected_metadata_hash"]):
        raise PanelError("The panel files changed before the update.")
    # The installed model owns generated Nginx, companion JSON and panel DB writes.
    os.chdir(PANEL_ROOT)
    for directory in (PANEL_ROOT, PANEL_ROOT / "class"):
        if str(directory) not in sys.path:
            sys.path.insert(0, str(directory))
    import public
    model_module = load_module(PANEL_ROOT / MODULE_PATH, "_yunlan_installed_proxy_model")
    return public, model_module.main(), conf_path, metadata_path


def internal_inspect(payload):
    public, model, conf_path, metadata_path = installed_model(payload)
    original = document(checked_bytes(metadata_path))
    request = public.dict_obj()
    request.site_name = payload["site_name"]
    inspected = model.read_json_conf(request)
    if (not isinstance(inspected, dict) or inspected.get("status") != 0
            or inspected.get("message") != original):
        raise PanelError("The installed panel would normalize existing metadata; no update was made.")
    if (not callable(getattr(model, "set_url_proxy", None))
            or payload.get("needs_custom_update") and not callable(getattr(model, "set_url_custom_conf", None))):
        raise PanelError("The installed panel does not support the required structured proxy update.")
    request.proxy_json_conf = copy.deepcopy(original)
    request.keepuri = 1
    model.generate_config(request)
    if (not metadata_matches(request.proxy_json_conf, original)
            or canonical_configuration(request.site_conf.encode("utf-8"))
            != canonical_configuration(checked_bytes(conf_path))):
        raise PanelError("The installed panel would regenerate unrelated configuration; no update was made.")


def internal_api(payload):
    site_name, target = payload["site_name"], payload["target"]
    origin(target)
    public, model, _conf_path, metadata_path = installed_model(payload)
    current = document(checked_bytes(metadata_path))
    _index, route = root_route(current)
    request_values = parameters(route, target)
    request_values["site_name"] = site_name
    request = public.dict_obj()
    for key, value in request_values.items():
        setattr(request, key, value)
    result = model.set_url_proxy(request)
    if not isinstance(result, dict) or result.get("status") != 0:
        raise PanelError("The panel did not accept the selected proxy route update.")
    custom = payload.get("custom_conf")
    if not isinstance(custom, str) or len(custom.encode("utf-8")) > MAX_BYTES:
        raise PanelError("The panel route custom configuration is invalid.")
    current_metadata = document(checked_bytes(metadata_path))
    _index, current_route = root_route(current_metadata)
    if current_route.get("custom_conf", "") != custom:
        if not callable(getattr(model, "set_url_custom_conf", None)):
            raise PanelError("The installed panel does not support structured custom proxy settings.")
        custom_request = public.dict_obj()
        custom_request.site_name = site_name
        custom_request.proxy_path = "/"
        custom_request.custom_conf = custom
        result = model.set_url_custom_conf(custom_request)
        if not isinstance(result, dict) or result.get("status") != 0:
            raise PanelError("The panel did not accept the safe proxy header update.")


def main():
    if sys.argv[1:] not in (["--internal-api"], ["--internal-inspect"]):
        return 2
    response, status = {"ok": False}, 1
    try:
        raw = sys.stdin.buffer.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise PanelError("The local panel request exceeded its size limit.")
        payload = document(raw)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            if sys.argv[1] == "--internal-inspect":
                internal_inspect(payload)
            else:
                internal_api(payload)
        response, status = {"ok": True}, 0
    except Exception:
        pass
    print(json.dumps(response))
    return status


if __name__ == "__main__":
    sys.exit(main())
