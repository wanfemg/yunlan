#!/usr/bin/env python3
"""Connect one recognized host Nginx entry to the independent login probe."""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import fnmatch
import hashlib
from html.parser import HTMLParser
import http.client
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
from urllib.parse import urlsplit


MAX_CONFIG = 1024 * 1024
STATE_NAME = ".yunlan.probe-routing.json"
PANEL_SITES = Path("/www/server/proxy_project/sites")
AUTH_PATHS = (
    "/login", "/register", "/api/user/login", "/api/user/register",
    "/api/user/login/2fa", "/api/user/passkey/login/finish",
    "/api/oauth/telegram/login", "/api/oauth/github", "/_siteadmin_probe/agent.js",
)


class RoutingError(Exception):
    pass


class RoutingParser(argparse.ArgumentParser):
    def error(self, message):
        raise RoutingError("自动接入参数无效；只接受安装目录和 prepare/apply/verify/rollback 操作。")


@dataclass
class Token:
    value: str
    start: int
    end: int
    syntax: bool = False


@dataclass
class Directive:
    tokens: list
    children: list = field(default_factory=list)
    block: bool = False
    close: int = 0

    @property
    def name(self):
        return self.tokens[0].value

    @property
    def arguments(self):
        return [token.value for token in self.tokens[1:]]


def tokenize(text):
    """Keep source offsets while distinguishing Nginx syntax from quoted data."""
    tokens, index = [], 0
    while index < len(text):
        if text[index].isspace():
            index += 1
            continue
        if text[index] == "#":
            newline = text.find("\n", index)
            index = len(text) if newline < 0 else newline + 1
            continue
        start = index
        if text[index] in "{};":
            tokens.append(Token(text[index], index, index + 1, True))
            index += 1
            continue
        value, quote = [], None
        while index < len(text):
            char = text[index]
            if char == "\\":
                index += 1
                if index >= len(text):
                    raise RoutingError("Nginx 配置包含不完整的转义字符。")
                escaped = text[index]
                value.append(escaped if escaped in "\\\"' #;{}\t" else "\\" + escaped)
                index += 1
                continue
            if quote:
                if char == quote:
                    quote = None
                else:
                    value.append(char)
                index += 1
                continue
            if char in "'\"":
                quote = char
                index += 1
                continue
            if char == "$" and text[index:index + 2] == "${":
                end = text.find("}", index + 2)
                if end < 0:
                    raise RoutingError("Nginx 配置包含不完整的变量。")
                value.append(text[index:end + 1])
                index = end + 1
                continue
            if char.isspace() or char in "{};#":
                break
            value.append(char)
            index += 1
        if quote:
            raise RoutingError("Nginx 配置包含未闭合的引号。")
        if index == start:
            raise RoutingError("Nginx 配置无法完整识别。")
        tokens.append(Token("".join(value), start, index))
    return tokens


def parse_nginx(text):
    tokens = tokenize(text)
    index = 0

    def parse_block(nested=False):
        nonlocal index
        nodes, pending = [], []
        while index < len(tokens):
            token = tokens[index]
            index += 1
            if token.syntax and token.value == "}":
                if not nested or pending:
                    raise RoutingError("Nginx 配置块结构无效。")
                return nodes, token.start
            if token.syntax and token.value in (";", "{"):
                if not pending:
                    raise RoutingError("Nginx 配置指令结构无效。")
                node = Directive(pending, block=token.value == "{")
                pending = []
                if node.block:
                    node.children, node.close = parse_block(True)
                nodes.append(node)
            else:
                pending.append(token)
        if pending or nested:
            raise RoutingError("Nginx 配置块未闭合。")
        return nodes, len(text)

    return parse_block()[0]


def children(node, name):
    return [item for item in node.children if item.name == name]


def server_blocks(nodes):
    found = []
    for node in nodes:
        if node.name == "include" and not node.block:
            continue
        if node.name == "server" and node.block:
            found.append(node)
        elif node.name == "http" and node.block:
            found.extend(server_blocks(node.children))
    return found


def included_files(pattern, configurations):
    prefix = Path(next(iter(configurations))).parent
    pattern = Path(pattern) if Path(pattern).is_absolute() else prefix / pattern
    parts = pattern.parts
    return sorted(
        str(Path(path)) for path in configurations
        if len(Path(path).parts) == len(parts)
        and all(fnmatch.fnmatchcase(part, expected) for part, expected in zip(Path(path).parts, parts))
    )


def expand_includes(nodes, source, configurations, stack=()):
    if len(stack) >= 16:
        raise RoutingError("入口 include 层级过深，未自动修改。")
    expanded = []
    configured = {str(Path(path)): text for path, text in configurations.items()}
    for node in nodes:
        if node.name == "include":
            if node.block or len(node.arguments) != 1 or "$" in node.arguments[0]:
                raise RoutingError("入口 include 无法静态确定，未自动修改。")
            pattern = node.arguments[0]
            targets = included_files(pattern, configured)
            if not targets and not any(character in pattern for character in "*?["):
                raise RoutingError("入口引用的配置未出现在活动 Nginx 配置中。")
            for target in targets:
                if target in stack:
                    raise RoutingError("入口 include 存在循环，未自动修改。")
                included = parse_nginx(configured[target])
                expanded.extend(expand_includes(included, target, configurations, (*stack, target)))
        else:
            copied = Directive(node.tokens, block=node.block, close=node.close)
            copied.source = str(source)
            copied.children = expand_includes(node.children, source, configurations, stack) if node.block else []
            expanded.append(copied)
    return expanded


def server_contexts(configurations):
    parsed = {str(Path(path)): parse_nginx(text) for path, text in configurations.items()}
    included = set()

    def collect_includes(nodes):
        for node in nodes:
            if node.name == "include" and len(node.arguments) == 1:
                included.update(included_files(node.arguments[0], parsed))
            collect_includes(node.children)

    for nodes in parsed.values():
        collect_includes(nodes)
    roots = [path for path in parsed if path not in included]
    if not roots:
        raise RoutingError("活动 Nginx 配置存在循环或缺少可确认的入口。")
    contexts = []

    def collect_servers(nodes, inherited=()):
        for node in nodes:
            if node.name == "http" and node.block:
                own_headers = children(node, "proxy_set_header")
                collect_servers(node.children, own_headers or inherited)
            elif node.name == "server" and node.block:
                contexts.append((node, children(node, "proxy_set_header") or inherited))

    for path in roots:
        collect_servers(expand_includes(parsed[path], path, configurations, (path,)))
    return contexts


def normalized_origin(raw):
    try:
        value = urlsplit(raw)
        if (value.scheme not in ("http", "https") or not value.hostname or value.username is not None
                or value.password is not None or value.path not in ("", "/") or value.query or value.fragment
                or "$" in raw or any(char in raw for char in "\r\n\0")):
            raise ValueError
        host = value.hostname.lower()
        if host == "localhost":
            host = "127.0.0.1"
        return value.scheme, host, value.port or (443 if value.scheme == "https" else 80)
    except (ValueError, TypeError):
        raise RoutingError("入口或上游必须是无凭据的 HTTP(S) 根地址。") from None


def origin_url(scheme, host, port):
    address = "[" + host + "]" if ":" in host else host
    return scheme + "://" + address + ":" + str(port)


def listen_endpoint(server, hostname, entry_origin=""):
    expected = normalized_origin(entry_origin) if entry_origin else None
    choices = []
    for directive in children(server, "listen"):
        args = directive.arguments
        if not args or any(word not in ("ssl", "http2", "default_server") for word in args[1:]):
            raise RoutingError("入口监听配置不受自动接入支持。")
        address = args[0]
        if address.isdecimal():
            host, port = "127.0.0.1", int(address)
        else:
            match = re.fullmatch(r"(\[[^\]]+\]|[^:]+):(\d+)", address)
            if not match:
                raise RoutingError("入口监听地址无法唯一识别。")
            host, port = match.group(1).strip("[]"), int(match.group(2))
            if host in ("0.0.0.0", "*"):
                host = "127.0.0.1"
            elif host == "::":
                host = "::1"
            elif not ipaddress.ip_address(host).is_loopback:
                raise RoutingError("入口未提供可本机验证的监听地址。")
        if not 1 <= port <= 65535:
            raise RoutingError("入口监听端口无效。")
        scheme = "https" if "ssl" in args[1:] else "http"
        if expected and (scheme != expected[0] or port != expected[2]):
            continue
        choices.append({"scheme": scheme, "address": host, "port": port, "hostname": hostname})
    unique = {json.dumps(item, sort_keys=True): item for item in choices}
    choices = list(unique.values())
    if not expected:
        secure = [item for item in choices if item["scheme"] == "https"]
        choices = secure or choices
    groups = {(item["scheme"], item["port"], item["hostname"]) for item in choices}
    if len(groups) == 1 and choices:
        ipv4 = [item for item in choices if item["address"] == "127.0.0.1"]
        choices = ipv4 or [choices[0]]
    if len(choices) != 1:
        raise RoutingError("入口监听无法唯一确定，请设置 PROBE_ENTRY_ORIGIN。")
    return choices[0]


def check_shadowed_routes(server, root_location):
    for node in server.children:
        if node.name in ("rewrite", "return", "try_files") or node.block and node.name != "location":
            raise RoutingError("入口含有未展开的 include 或不受支持的条件块，未作修改。")
        if node.name != "location" or node is root_location:
            continue
        args = node.arguments
        if args and args[0] in ("~", "~*") and safe_static_regex(args[-1]):
            continue
        if not args or args[0] in ("~", "~*") or args[-1].startswith("@"):
            raise RoutingError("入口含有无法静态确认的正则或命名路由。")
        exact = args[0] == "="
        path = args[-1]
        if not path.startswith("/") or "$" in path:
            raise RoutingError("入口含有无法识别的路由。")
        if (any(candidate == path if exact else candidate.startswith(path) for candidate in AUTH_PATHS)
                or any(path.startswith(prefix) for prefix in ("/api/user", "/api/oauth", "/_siteadmin_probe"))):
            raise RoutingError("更具体的路由会绕过认证或脚本采集，未自动修改。")
    if any(node.block or node.name in ("rewrite", "return", "try_files") for node in root_location.children):
        raise RoutingError("根路由含有未展开的 include 或条件块，未作修改。")


def safe_static_regex(pattern):
    if pattern.startswith(r"^/\.well-known/"):
        return pattern in (r"^/\.well-known/", r"^/\.well-known/.*$")
    match = re.fullmatch(r"(?:\.\*)?\\\.\(([^)]+)\)\$", pattern)
    if not match:
        match = re.fullmatch(r"(?:\.\*)?\\\.([A-Za-z0-9]+)\$", pattern)
    extensions = set(match.group(1).lower().split("|")) if match else set()
    allowed = {"js", "css", "gif", "jpg", "jpeg", "png", "bmp", "swf", "ico", "svg",
               "woff", "woff2", "ttf", "eot", "map", "webp", "avif"}
    # agent.js must always reach the probe, including when static assets have a regex route.
    return bool(extensions) and extensions <= allowed and "js" not in extensions


def required_headers(location):
    defaults = {
        "host": ("Host", "$http_host"),
        "x-real-ip": ("X-Real-IP", "$remote_addr"),
        "x-forwarded-for": ("X-Forwarded-For", "$remote_addr"),
        "x-forwarded-proto": ("X-Forwarded-Proto", "$scheme"),
    }
    existing = {}
    allowed = {
        "host": {"$host", "$http_host"}, "x-real-ip": {"$remote_addr"},
        "x-forwarded-for": {"$remote_addr", "$proxy_add_x_forwarded_for"},
        "x-forwarded-proto": {"$scheme"},
    }
    for directive in children(location, "proxy_set_header"):
        args = directive.arguments
        if len(args) != 2:
            raise RoutingError("根路由包含无法唯一识别的代理头设置。")
        key = args[0].lower()
        if key not in defaults:
            continue
        if key in existing or args[1] not in allowed[key]:
            raise RoutingError("入口代理头存在重复或不受支持的来源设置。")
        existing[key] = args[1]
    missing = [value for key, value in defaults.items() if key not in existing]
    return "".join("\n        proxy_set_header " + key + " " + value + ";" for key, value in missing) + ("\n    " if missing else "")


def find_candidate(configurations, origins, entry_origin="", explicit_path=""):
    expected = {normalized_origin(origin) for origin in origins}
    entry_host = normalized_origin(entry_origin)[1] if entry_origin else None
    matches = []
    source_paths = {str(Path(path)): str(path) for path in configurations}
    configurations = {str(Path(path)): text for path, text in configurations.items()}
    contexts = server_contexts(configurations)
    for server, inherited_headers in contexts:
        names = [name for item in children(server, "server_name") for name in item.arguments]
        if entry_host and entry_host not in [name.lower() for name in names]:
            continue
        for location in children(server, "location"):
            if location.arguments not in (["/"], ["^~", "/"]):
                continue
            passes = children(location, "proxy_pass")
            if len(passes) != 1 or len(passes[0].arguments) != 1:
                continue
            token = passes[0].tokens[1]
            try:
                target = normalized_origin(token.value)
            except RoutingError:
                continue
            if target not in expected:
                continue
            path = location.source
            if explicit_path and Path(explicit_path) not in (Path(path), Path(server.source)):
                continue
            if any(getattr(directive, "source", path) != path for directive in passes):
                raise RoutingError("根代理目标位于另一配置片段中，未自动修改。")
            uses = sum(
                1 for other, _headers in contexts for item in children(other, "location")
                if getattr(item, "source", "") == path
                and item.tokens[0].start == location.tokens[0].start and item.close == location.close
            )
            if uses != 1:
                raise RoutingError("根代理配置被多个入口共用，未修改共享片段。")
            check_shadowed_routes(server, location)
            header_insertion = required_headers(location)
            if header_insertion and not children(location, "proxy_set_header") and inherited_headers:
                raise RoutingError("新增代理头会覆盖上级继承设置，未自动修改入口。")
            hostnames = [entry_host] if entry_host else names
            if (len(hostnames) != 1 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", hostnames[0])
                    or hostnames[0] == "_"):
                raise RoutingError("入口域名无法唯一确定，请设置 PROBE_ENTRY_ORIGIN。")
            matches.append({
                "path": source_paths[path], "server_path": source_paths[server.source],
                "span": [token.start, token.end],
                "original_token": configurations[path][token.start:token.end], "proxy_origin": token.value,
                "vhost": listen_endpoint(server, hostnames[0], entry_origin),
                "header_position": location.close, "header_insertion": header_insertion,
                "existing_headers": {
                    item.arguments[0].lower(): item.arguments[1]
                    for item in children(location, "proxy_set_header") if len(item.arguments) == 2
                },
            })
    if len(matches) != 1:
        raise RoutingError("未找到唯一可识别的 NewAPI 根代理入口，需要手动接入。")
    return matches[0]


def configuration_helper():
    path = Path(__file__).resolve().with_name("configure-install.py")
    spec = importlib.util.spec_from_file_location("yunlan_routing_config", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def panel_helper():
    path = Path(__file__).resolve().with_name("probe-panel.py")
    if not path.is_file():
        raise RoutingError("宝塔结构化接入适配器尚不可用，未修改生成配置。")
    spec = importlib.util.spec_from_file_location("yunlan_routing_panel", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def digest(content):
    return hashlib.sha256(content).hexdigest()


def within(path, parent):
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def no_symlinks(path):
    if any(item.is_symlink() for item in [path, *path.parents]):
        raise RoutingError("配置路径包含符号链接，未作修改。")


def external_path(path, root, protected=()):
    path = Path(path)
    if not path.is_absolute():
        raise RoutingError("入口配置必须使用绝对路径。")
    no_symlinks(path)
    resolved = path.resolve()
    if any(within(resolved, Path(parent).resolve()) for parent in [root, *protected]):
        raise RoutingError("入口配置位于项目目录中，已阻止修改项目文件。")
    if not path.is_file() or path.stat().st_size > MAX_CONFIG:
        raise RoutingError("入口配置不是普通文件或超过大小限制。")
    return resolved


def assert_panel_paths(root, state):
    if state.get("panel_plan"):
        for key in ("conf_path", "metadata_path"):
            external_path(state["panel_plan"][key], root, state.get("protected", []))


def run_command(arguments, limit=4 * MAX_CONFIG):
    try:
        result = subprocess.run(arguments, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, encoding="utf-8", errors="strict", timeout=25, check=False)
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        raise RoutingError("读取宿主机服务状态失败，入口尚未接入。") from None
    if result.returncode or len(result.stdout.encode("utf-8")) > limit:
        raise RoutingError("宿主机服务检查失败，未显示可能包含凭据的原始输出。")
    return result.stdout


def nginx_executable():
    bundled = Path("/www/server/nginx/sbin/nginx")
    executable = str(bundled) if bundled.is_file() else shutil.which("nginx")
    if not executable:
        raise RoutingError("未找到宿主机 Nginx；服务可运行，但入口尚未接入。")
    return executable


def nginx_files(executable):
    output = run_command([executable, "-T"])
    paths = re.findall(r"(?m)^# configuration file (.+):\s*$", output)
    if not paths or len(paths) > 256 or len(paths) != len(set(paths)):
        raise RoutingError("无法唯一读取 Nginx 的活动配置文件。")
    return [Path(path) for path in paths]


def active_configurations(executable):
    configurations = {}
    for path in nginx_files(executable):
        no_symlinks(path)
        if not path.is_file() or path.stat().st_size > MAX_CONFIG:
            raise RoutingError("活动 Nginx 配置不是普通文件或超过大小限制。")
        configurations[str(path)] = path.read_text(encoding="utf-8")
    return configurations


def configuration_snapshot(configurations, selected_path):
    records = [
        (str(Path(path)), None if Path(path) == Path(selected_path) else digest(text.encode("utf-8")))
        for path, text in configurations.items()
    ]
    return digest(json.dumps(sorted(records), separators=(",", ":")).encode("utf-8"))


def assert_configuration_snapshot(state):
    configurations = active_configurations(nginx_executable())
    if (not state.get("configuration_snapshot")
            or configuration_snapshot(configurations, state["path"]) != state["configuration_snapshot"]):
        raise RoutingError("活动入口或 include 配置在规划后发生变化，需要重新生成接入计划。")


def managed_panel_project(path, server_name):
    if "/proxy_project/" in str(path).replace("\\", "/"):
        return True
    if not PANEL_SITES.exists():
        return False
    for name in {path.stem, server_name}:
        if (PANEL_SITES / name).exists() or (PANEL_SITES / (name + ".json")).exists():
            return True
    return False


def read_state(root):
    path = root / STATE_NAME
    no_symlinks(path)
    if not path.exists():
        return {}
    if not path.is_file() or path.stat().st_size > 65536:
        raise RoutingError("探针接入状态文件无效。")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise RoutingError("探针接入状态文件无效。")
    return value


def save_state(root, state):
    configuration_helper().atomic_write(root / STATE_NAME, json.dumps(state, ensure_ascii=False, indent=2) + "\n")


def settings(root):
    helper = configuration_helper()
    lines, values = helper.read_env(root / ".env")
    stored = helper.saved_workspace_connections()
    for key in ("APP_MODE", "NEWAPI_UPSTREAM"):
        if key in stored:
            values[key] = stored[key]
    return lines, values


def probe_origin(values):
    host = values.get("PROBE_BIND_ADDRESS") or "127.0.0.1"
    try:
        address = ipaddress.ip_address(host)
        port = int(values.get("PROBE_HOST_PORT") or "18081")
    except ValueError:
        raise RoutingError("探针地址或端口无效。") from None
    if not address.is_loopback or not 1 <= port <= 65535:
        raise RoutingError("自动接入要求探针发布地址仅绑定本机回环。")
    return origin_url("http", str(address), port)


def shared_networks(root, helper):
    identifiers = helper.docker_text(
        "ps", "--filter", "label=com.docker.compose.project=yunlan",
        "--filter", "label=com.docker.compose.service=site-admin", "--format", "{{.ID}}",
    ).split()
    if len(identifiers) > 1:
        raise RoutingError("存在多个后台容器，无法确认上游网络。")
    available = set()
    if identifiers:
        inspected = helper.docker_json("inspect", identifiers[0])
        available.update(inspected[0].get("NetworkSettings", {}).get("Networks", {}))
    overlay = root / ".yunlan.compose.yaml"
    no_symlinks(overlay)
    if overlay.is_file() and overlay.stat().st_size <= 256 * 1024:
        document = json.loads(overlay.read_text(encoding="utf-8"))
        available.update(item.get("name") for item in document.get("networks", {}).values()
                         if isinstance(item, dict) and item.get("external") is True)
    return available


def upstream_details(root, values):
    helper = configuration_helper()
    explicit = values.get("_NEWAPI_CONTAINER") or os.environ.get("YUNLAN_NEWAPI_CONTAINER")
    selected = helper.select_container(SimpleNamespace(newapi_container=explicit), None)
    if not selected or not selected.get("State", {}).get("Running"):
        raise RoutingError("未找到正在运行的 NewAPI 容器，未猜测入口。")
    name = str(selected.get("Name", "")).lstrip("/")
    if explicit:
        identifier = str(selected.get("Id", ""))
        if explicit.lstrip("/") != name and not (identifier and identifier.startswith(explicit)):
            raise RoutingError("所选 NewAPI 容器与明确指定的实例不一致。")
    else:
        candidates = []
        for container in helper.inspect_running_containers():
            candidate_name = str(container.get("Name", "")).lstrip("/")
            configuration = container.get("Config", {})
            image = str(configuration.get("Image", ""))
            service = (configuration.get("Labels", {}) or {}).get("com.docker.compose.service")
            if (re.search(r"(^|[-_])new-api([-_]|$)", candidate_name, re.I)
                    or re.search(r"(^|/)new-api([-_:]|$)", image, re.I) or service == "new-api"):
                candidates.append(candidate_name)
        if len(set(candidates)) != 1 or name not in candidates:
            raise RoutingError("存在多个或无法确认的 NewAPI 实例，请明确指定 --newapi-container。")
    values["_SELECTED_NEWAPI_CONTAINER"] = name
    environment = helper.container_environment(selected)
    port = helper.container_http_port(selected, environment)
    labels = selected.get("Config", {}).get("Labels", {}) or {}
    protected = [labels["com.docker.compose.project.working_dir"]] if labels.get("com.docker.compose.project.working_dir") else []
    protected.extend(str(Path(path).parent) for path in labels.get("com.docker.compose.project.config_files", "").split(",") if path)
    protected.extend(mount["Source"] for mount in selected.get("Mounts", [])
                     if isinstance(mount, dict) and mount.get("Source"))
    source = values.get("NEWAPI_UPSTREAM", "")
    normalized = normalized_origin(source)
    matches = [source]
    published = selected.get("NetworkSettings", {}).get("Ports", {}).get(str(port) + "/tcp", []) or []
    for binding in published:
        if binding.get("HostIp", "") in ("", "0.0.0.0", "127.0.0.1", "::", "::1"):
            host_port = str(binding.get("HostPort", ""))
            if host_port.isdecimal() and 1 <= int(host_port) <= 65535:
                matches.append(origin_url("http", "127.0.0.1", int(host_port)))
    networks = selected.get("NetworkSettings", {}).get("Networks", {}) or {}
    aliases = {name.lower()}
    for details in networks.values():
        aliases.update(str(alias).lower() for alias in details.get("Aliases", []) if alias)
        aliases.add(str(details.get("IPAddress", "")).lower())
    if normalized[1] in aliases and normalized[2] == port:
        direct = source.rstrip("/")
    else:
        usable = set(helper.container_network_names(selected)) & shared_networks(root, helper)
        if not usable or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name):
            raise RoutingError("公网入口缺少可确认的 Docker 直连上游及共享网络，未自动接入。")
        direct = origin_url("http", name, port)
    if normalized_origin(direct) == normalized_origin(probe_origin(values)):
        raise RoutingError("探针上游会指向自身，已阻止回环转发。")
    return direct, matches, protected


class LocalHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, endpoint):
        super().__init__(endpoint["hostname"], endpoint["port"], timeout=8, context=ssl.create_default_context())
        self.local_address = endpoint["address"]

    def connect(self):
        sock = socket.create_connection((self.local_address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def local_get(endpoint, path, secret=""):
    connection = (LocalHTTPSConnection(endpoint) if endpoint["scheme"] == "https"
                  else http.client.HTTPConnection(endpoint["address"], endpoint["port"], timeout=8))
    host = endpoint["hostname"]
    if endpoint["port"] != (443 if endpoint["scheme"] == "https" else 80):
        host += ":" + str(endpoint["port"])
    headers = {"Host": host, "Accept": "text/html", "Accept-Encoding": "identity"}
    if secret:
        headers["X-Siteadmin-Probe"] = secret
    try:
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        body = response.read(MAX_CONFIG + 1)
        if len(body) > MAX_CONFIG:
            raise RoutingError("入口响应超过验证大小限制。")
        response_headers = {}
        for name, value in response.getheaders():
            key = name.lower()
            if key == "content-security-policy" and key in response_headers:
                response_headers[key] += "," + value
            else:
                response_headers[key] = value
        return response.status, response_headers, body
    except (OSError, http.client.HTTPException):
        raise RoutingError("入口或探针的本机请求失败。") from None
    finally:
        connection.close()


def direct_endpoint(origin):
    scheme, host, port = normalized_origin(origin)
    return {"scheme": scheme, "address": host, "port": port, "hostname": host}


class ProbePage(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.nonces = []
        self.policies = []

    def handle_starttag(self, tag, attributes):
        values = dict(attributes)
        if tag == "script" and values.get("src") == "/_siteadmin_probe/agent.js":
            self.nonces.append(values.get("nonce") or "")
        if tag == "meta" and (values.get("http-equiv") or "").lower() == "content-security-policy":
            self.policies.append(values.get("content") or "")


def injected_script_allowed(headers, body):
    page = ProbePage()
    page.feed(body.decode("utf-8", errors="replace"))
    policies = headers.get("content-security-policy", "").split(",") + page.policies
    for nonce in page.nonces:
        permitted = True
        for policy in policies:
            directives = {}
            for raw in policy.split(";"):
                parts = raw.split()
                if parts:
                    directives.setdefault(parts[0].lower(), parts[1:])
            if "sandbox" in directives and "allow-scripts" not in directives["sandbox"]:
                permitted = False
                break
            sources = next((directives[key] for key in ("script-src-elem", "script-src", "default-src")
                            if key in directives), None)
            if sources is None:
                continue
            strict = "'strict-dynamic'" in sources and any(
                source.startswith(("'nonce-", "'sha")) for source in sources
            )
            if not ((nonce and "'nonce-" + nonce + "'" in sources)
                    or not strict and ("'self'" in sources or "*" in sources)):
                permitted = False
                break
        if permitted:
            return True
    return False


def assert_active(endpoint, attempts=6):
    for attempt in range(attempts):
        try:
            status, headers, body = local_get(endpoint, "/login")
            if (status == 200 and headers.get("x-siteadmin-probe") == "active"
                    and headers.get("x-siteadmin-probe-device") == "enabled"
                    and injected_script_allowed(headers, body)):
                return
        except RoutingError:
            pass
        if attempt + 1 < attempts:
            time.sleep(0.2)
    raise RoutingError("入口未通过探针标记和浏览器脚本注入验证。")


def probe_generation():
    helper = configuration_helper()
    identifiers = helper.docker_text(
        "ps", "--filter", "label=com.docker.compose.project=yunlan",
        "--filter", "label=com.docker.compose.service=login-probe", "--format", "{{.ID}}",
    ).split()
    if len(identifiers) != 1:
        raise RoutingError("无法唯一确认探针运行实例。")
    document = helper.docker_json("inspect", identifiers[0])[0]
    started = document.get("State", {}).get("StartedAt")
    if not document.get("State", {}).get("Running") or not started:
        raise RoutingError("探针尚未持续运行。")
    return str(document.get("Id", identifiers[0])) + ":" + str(started)


def replace_external(path, content, metadata):
    no_symlinks(path)
    descriptor, temporary = tempfile.mkstemp(prefix=".yunlan-probe-", dir=path.parent)
    try:
        os.fchmod(descriptor, metadata["mode"]) if hasattr(os, "fchmod") else os.chmod(temporary, metadata["mode"])
        if hasattr(os, "fchown"):
            os.fchown(descriptor, metadata["uid"], metadata["gid"])
        with os.fdopen(descriptor, "wb") as output:
            descriptor = None
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        no_symlinks(path)
        os.replace(temporary, path)
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if os.path.exists(temporary):
            os.unlink(temporary)


def patched_content(original, state):
    text = original.decode("utf-8")
    edits = [(state["span"][0], state["span"][1], state["replacement"])]
    if state.get("header_insertion"):
        edits.append((state["header_position"], state["header_position"], state["header_insertion"]))
    for start, end, replacement in sorted(edits, reverse=True):
        text = text[:start] + replacement + text[end:]
    return text.encode("utf-8")


def reload_nginx(executable):
    run_command([executable, "-t"])
    run_command([executable, "-s", "reload"])


def original_backup(root, state, original):
    directory = root / ".runtime" / "probe-routing"
    no_symlinks(directory)
    directory.mkdir(parents=True, exist_ok=True)
    backup = directory / (state["original_hash"] + ".conf")
    no_symlinks(backup)
    if backup.exists():
        if not backup.is_file() or digest(backup.read_bytes()) != state["original_hash"]:
            raise RoutingError("已有原始备份校验失败，未覆盖备份。")
    else:
        configuration_helper().atomic_write(backup, original.decode("utf-8"))
    return str(backup.relative_to(root))


def rollback(root, state):
    if not state.get("path") or not (state.get("backup") or state.get("panel_plan")):
        return state
    path = external_path(state["path"], root, state.get("protected", []))
    current = path.read_bytes()
    if state.get("panel_plan"):
        assert_panel_paths(root, state)
        try:
            state["panel_plan"] = panel_helper().rollback(root, state["panel_plan"])
        except Exception as error:
            if getattr(error, "plan", None):
                state["panel_plan"] = error.plan
            state.update(status="rollback_failed", reason="宝塔入口恢复未通过，未覆盖独立改动。")
            save_state(root, state)
            raise RoutingError(state["reason"]) from None
        reload_nginx(nginx_executable())
        state["original_hash"] = digest(path.read_bytes())
        state.update(status="rolled_back", reason="已通过宝塔结构化接口恢复原始入口。", restart_required=False)
        save_state(root, state)
        return state
    if digest(current) == state.get("original_hash"):
        reload_nginx(nginx_executable())
        state.update(status="rolled_back", reason="入口已是原始配置。")
        save_state(root, state)
        return state
    if digest(current) != state.get("patched_hash"):
        raise RoutingError("入口配置已被其他操作修改，未覆盖现有内容。")
    backup = root / state["backup"]
    no_symlinks(backup)
    if not within(backup.resolve(), (root / ".runtime" / "probe-routing").resolve()):
        raise RoutingError("原始备份路径无效。")
    original = backup.read_bytes()
    if digest(original) != state.get("original_hash"):
        raise RoutingError("原始备份校验失败，未修改入口。")
    try:
        replace_external(path, original, state["metadata"])
        reload_nginx(nginx_executable())
    except Exception:
        state.update(status="rollback_failed", reason="原入口恢复未通过 Nginx 校验和重载。")
        save_state(root, state)
        raise RoutingError(state["reason"]) from None
    state.update(status="rolled_back", reason="已恢复原始入口配置。", restart_required=False)
    save_state(root, state)
    return state


def prepare(root, values, state):
    helper = configuration_helper()
    enabled = helper.boolean_setting(values.get("LOGIN_PROBE_ENABLED") or "true", "LOGIN_PROBE_ENABLED") == "true"
    automatic = helper.boolean_setting(values.get("PROBE_AUTO_INJECT") or "true", "PROBE_AUTO_INJECT") == "true"
    if values.get("APP_MODE") == "demo" or not enabled or not automatic:
        if (state.get("backup") or state.get("panel_plan")) and state.get("status") != "rolled_back":
            state = rollback(root, state)
        state.update(status="skipped", reason="演示模式或明确关闭探针/自动接入；未声称流量已接通。")
        save_state(root, state)
        return state
    probe = probe_origin(values)
    if not values.get("_NEWAPI_CONTAINER") and state.get("container_name"):
        values["_NEWAPI_CONTAINER"] = state["container_name"]
    if (state.get("backup") or state.get("panel_plan")) and state.get("path"):
        path = external_path(state["path"], root, state.get("protected", []))
        current_hash = digest(path.read_bytes())
        if current_hash == state.get("patched_hash"):
            if (state.get("probe_origin") != probe
                    or state.get("source_upstream") != values.get("NEWAPI_UPSTREAM")
                    or state.get("entry_setting", "") != values.get("PROBE_ENTRY_ORIGIN", "")
                    or state.get("nginx_setting", "") != values.get("PROBE_NGINX_CONF", "")
                    or values.get("_NEWAPI_CONTAINER") != state.get("container_name")
                    or configuration_snapshot(active_configurations(nginx_executable()), state["path"])
                    != state.get("configuration_snapshot")):
                state = rollback(root, state)
                current_hash = state["original_hash"]
            else:
                lines, current = helper.read_env(root / ".env")
                if current.get("PROBE_NEWAPI_UPSTREAM") != state.get("direct_upstream"):
                    helper.update_env(root / ".env", lines, {"PROBE_NEWAPI_UPSTREAM": state["direct_upstream"]})
                state["status"] = "applied"
                return state
        if current_hash != state.get("original_hash"):
            raise RoutingError("已管理入口的内容发生变化，未覆盖现有配置。")
    executable = nginx_executable()
    direct, origins, protected = upstream_details(root, values)
    configurations = active_configurations(executable)
    explicit = values.get("PROBE_NGINX_CONF", "")
    candidate = find_candidate(configurations, origins, values.get("PROBE_ENTRY_ORIGIN", ""), explicit)
    path = external_path(candidate["path"], root, protected)
    server_path = Path(candidate["server_path"])
    managed = (managed_panel_project(path, candidate["vhost"]["hostname"])
               or managed_panel_project(server_path, candidate["vhost"]["hostname"]))
    if managed and path != server_path:
        raise RoutingError("宝塔生成入口的根路由位于独立片段，未直接修改面板生成配置。")
    original = path.read_bytes()
    text = original.decode("utf-8")
    start, end = candidate["span"]
    token = candidate["original_token"]
    if text[start:end] != token:
        raise RoutingError("入口配置读取期间发生变化，未作修改。")
    quote = token[0] if token[:1] in ("'", '"') else ""
    replacement = quote + probe + ("/" if candidate["proxy_origin"].endswith("/") else "") + quote
    details = path.stat()
    state = dict(candidate, version=1, status="prepared", reason="已找到唯一入口，尚未修改或声称接入。",
                 original_hash=digest(original), replacement=replacement,
                 direct_upstream=direct, protected=protected, probe_origin=probe,
                 configuration_snapshot=configuration_snapshot(configurations, path),
                 source_upstream=values.get("NEWAPI_UPSTREAM"), entry_setting=values.get("PROBE_ENTRY_ORIGIN", ""),
                 nginx_setting=values.get("PROBE_NGINX_CONF", ""),
                 container_name=values.get("_SELECTED_NEWAPI_CONTAINER"),
                 metadata={"mode": stat.S_IMODE(details.st_mode), "uid": details.st_uid, "gid": details.st_gid})
    state["patched_hash"] = digest(patched_content(original, state))
    if managed:
        state["panel_plan"] = panel_helper().prepare(root, path, candidate["proxy_origin"], probe)
        assert_panel_paths(root, state)
        state["patched_hash"] = state["panel_plan"]["expected_conf_hash"]
    save_state(root, state)
    lines, current = helper.read_env(root / ".env")
    if current.get("PROBE_NEWAPI_UPSTREAM") != direct:
        helper.update_env(root / ".env", lines, {"PROBE_NEWAPI_UPSTREAM": direct})
    return state


def apply(root, values, state):
    if state.get("status") == "skipped":
        return state
    assert_configuration_snapshot(state)
    if state.get("status") in ("applied", "verified"):
        path = external_path(state["path"], root, state.get("protected", []))
        if digest(path.read_bytes()) != state.get("patched_hash"):
            raise RoutingError("已管理入口发生变化，未声称接入成功。")
        try:
            assert_active(state["vhost"])
        except RoutingError:
            rollback(root, state)
            raise RoutingError("rolled_back：已有接入未通过验证，已恢复原始配置。") from None
        return state
    if state.get("status") != "prepared":
        raise RoutingError("尚无有效的入口接入计划。")
    if (values.get("NEWAPI_UPSTREAM") != state.get("source_upstream")
            or values.get("PROBE_NEWAPI_UPSTREAM") != state.get("direct_upstream")
            or probe_origin(values) != state.get("probe_origin")):
        raise RoutingError("探针或上游配置在计划后发生变化，需要重新生成计划。")
    path = external_path(state["path"], root, state.get("protected", []))
    original = path.read_bytes()
    if digest(original) != state["original_hash"]:
        raise RoutingError("入口配置在计划后发生变化，未作修改。")
    details = path.stat()
    state["metadata"] = {"mode": stat.S_IMODE(details.st_mode), "uid": details.st_uid, "gid": details.st_gid}
    endpoint = direct_endpoint(state["probe_origin"])
    health, _headers, body = local_get(endpoint, "/_siteadmin_probe/healthz")
    if health != 200 or json.loads(body).get("service") != "login-probe":
        raise RoutingError("独立探针尚未就绪，未修改入口。")
    baseline, _headers, _body = local_get(state["vhost"], "/login")
    if baseline != 200:
        raise RoutingError("原入口登录页未通过本机基线检查，未修改入口。")
    peer_status, _headers, peer_body = local_get(endpoint, "/_siteadmin_probe/peer", values.get("PROBE_SHARED_SECRET", ""))
    if peer_status != 200:
        raise RoutingError("无法验证探针可见的代理对端，未修改入口。")
    address = ipaddress.ip_address(json.loads(peer_body)["peer_ip"])
    cidr = str(address) + ("/32" if address.version == 4 else "/128")
    trusted = [value.strip() for value in values.get("PROBE_TRUSTED_PROXIES", "").split(",") if value.strip()]
    if any(ipaddress.ip_network(value, strict=False).prefixlen != ipaddress.ip_network(value, strict=False).max_prefixlen
           for value in trusted):
        raise RoutingError("自动接入仅允许单个代理 IP 的可信范围，未修改入口。")
    state["restart_required"] = cidr not in trusted
    state["probe_generation"] = probe_generation() if state["restart_required"] else ""
    if not state.get("panel_plan"):
        state["backup"] = original_backup(root, state, original)
    patched = patched_content(original, state)
    if not state.get("panel_plan") and digest(patched) != state["patched_hash"]:
        raise RoutingError("入口接入计划校验失败。")
    state.update(status="applying")
    save_state(root, state)
    if digest(path.read_bytes()) != state["original_hash"]:
        raise RoutingError("入口配置在切换前发生变化，未覆盖现有内容。")
    installed = False
    try:
        if state.get("panel_plan"):
            assert_panel_paths(root, state)
            adapter = panel_helper()
            try:
                state["panel_plan"] = adapter.apply(root, state["panel_plan"])
            except Exception as error:
                if getattr(error, "plan", None):
                    state["panel_plan"] = error.plan
                    if state["panel_plan"].get("status") == "rolled_back":
                        state.update(status="rolled_back", original_hash=digest(path.read_bytes()))
                        save_state(root, state)
                        raise RoutingError("rolled_back：宝塔结构化接入失败，已恢复原始入口。") from None
                    if state["panel_plan"].get("status") == "rollback_failed":
                        state.update(status="rollback_failed", reason="宝塔接入失败，自动恢复未完全通过。")
                        save_state(root, state)
                        raise RoutingError(state["reason"]) from None
                    state["patched_hash"] = state["panel_plan"].get("applied_conf_hash", state["patched_hash"])
                    installed = True
                raise
            state["patched_hash"] = state["panel_plan"]["applied_conf_hash"]
        else:
            replace_external(path, patched, state["metadata"])
        installed = True
        reload_nginx(nginx_executable())
        assert_active(state["vhost"])
        actual_status, _headers, actual_body = local_get(
            state["vhost"], "/_siteadmin_probe/peer", values.get("PROBE_SHARED_SECRET", ""),
        )
        if actual_status != 200:
            raise RoutingError("实际入口未能验证探针代理对端。")
        actual_peer = ipaddress.ip_address(json.loads(actual_body)["peer_ip"])
        cidr = str(actual_peer) + ("/32" if actual_peer.version == 4 else "/128")
        if cidr not in trusted and not state["restart_required"]:
            state["restart_required"] = True
            state["probe_generation"] = probe_generation()
        if state["restart_required"]:
            helper = configuration_helper()
            lines, current = helper.read_env(root / ".env")
            latest = [value.strip() for value in current.get("PROBE_TRUSTED_PROXIES", "").split(",") if value.strip()]
            if any(ipaddress.ip_network(value, strict=False).prefixlen != ipaddress.ip_network(value, strict=False).max_prefixlen
                   for value in latest):
                raise RoutingError("可信代理设置在接入期间发生变化，已停止自动接入。")
            if cidr not in latest:
                latest.append(cidr)
                helper.update_env(root / ".env", lines, {"PROBE_TRUSTED_PROXIES": ",".join(latest)})
        state.update(status="applied", reason="入口标记和脚本已验证；代理IP信任须重启探针后复验。", peer_cidr=cidr)
        save_state(root, state)
        return state
    except Exception:
        if state.get("status") == "rolled_back":
            raise RoutingError("rolled_back：入口接入未通过验证，已恢复原始配置。") from None
        if state.get("status") == "rollback_failed":
            raise RoutingError("宝塔接入失败，自动恢复未完全通过。") from None
        if installed:
            try:
                state = rollback(root, state)
            except Exception:
                state.update(status="rollback_failed", reason="入口接入失败，自动恢复未完全通过；请检查宿主机 Nginx。")
                save_state(root, state)
                raise RoutingError(state["reason"]) from None
        state.update(status="rolled_back", reason="入口接入未通过验证，已恢复原始配置。")
        save_state(root, state)
        raise RoutingError("rolled_back：入口接入未通过验证，已恢复原始配置。") from None


def verify(root, values, state):
    if state.get("status") == "skipped":
        return state
    assert_configuration_snapshot(state)
    if state.get("status") not in ("applied", "verified"):
        raise RoutingError("入口尚未成功接入。")
    path = external_path(state["path"], root, state.get("protected", []))
    if digest(path.read_bytes()) != state.get("patched_hash"):
        raise RoutingError("入口配置已变化，未声称接入成功。")
    if state.get("restart_required") and probe_generation() == state.get("probe_generation"):
        raise RoutingError("代理对端已写入配置，须先重启探针再验证。")
    peer_status, _headers, peer_body = local_get(
        state["vhost"], "/_siteadmin_probe/peer", values.get("PROBE_SHARED_SECRET", ""),
    )
    peer = json.loads(peer_body)
    if (peer_status != 200 or peer.get("trusted_proxy") is not True
            or str(ipaddress.ip_address(peer.get("peer_ip", ""))) != state.get("peer_cidr", "").split("/")[0]):
        raise RoutingError("探针运行中的单 IP 代理信任尚未验证。")
    assert_active(state["vhost"])
    state.update(status="verified", reason="入口标记、浏览器脚本及探针重启复验通过；未生成登录事件。", restart_required=False)
    save_state(root, state)
    return state


def main(arguments=None):
    root, state = None, {}
    state_loaded = False
    try:
        parser = RoutingParser(add_help=False)
        parser.add_argument("--root", type=Path, required=True)
        parser.add_argument("--action", choices=("prepare", "apply", "verify", "rollback"), required=True)
        parser.add_argument("--newapi-container")
        args = parser.parse_args(arguments)
        no_symlinks(args.root)
        root = args.root.resolve()
        state = read_state(root)
        state_loaded = True
        values = {} if args.action == "rollback" else settings(root)[1]
        if args.newapi_container:
            values["_NEWAPI_CONTAINER"] = args.newapi_container
        action = {"prepare": prepare, "apply": apply, "verify": verify}
        result = rollback(root, state) if args.action == "rollback" else action[args.action](root, values, state)
        print("[探针入口] " + result.get("status", "skipped") + "：" + result.get("reason", "未修改入口。"))
        return 0
    except Exception as error:
        message = str(error) if isinstance(error, RoutingError) else "探针自动接入未完成；服务可保持运行，但入口尚未验证。"
        if root is not None and state_loaded:
            try:
                if state.get("status") not in ("rolled_back", "rollback_failed", "applied", "verified"):
                    state.update(status="manual_required", reason=message)
                else:
                    state["last_error"] = message
                save_state(root, state)
            except Exception:
                message = "探针自动接入状态保存失败，入口尚未验证。"
        print("[探针入口] " + message, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
