#!/usr/bin/env python3
"""Run real Linux Nginx/probe routing against local NewAPI and collector fixtures.

Only Docker metadata, saved-connection discovery and probe generation use fixtures.
Nginx parsing, edits, syntax checks, reloads, HTTP requests, Go forwarding,
browser script execution, signed delivery and rollback all run normally.
"""

import argparse
from contextlib import contextmanager, ExitStack
import hashlib
import hmac
from http.client import HTTPConnection, HTTPSConnection
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import secrets
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parent
REPOSITORY = SCRIPTS.parent
sys.path.insert(0, str(SCRIPTS))

DEVICE_BROWSER = r"""
const fs = require("node:fs");
const vm = require("node:vm");
const http = require("node:http");
const https = require("node:https");
const input = JSON.parse(fs.readFileSync(0, "utf8"));
const captures = [];
const context = {
  URL, Date, Intl,
  location: {origin: input.origin, href: input.origin + "/login", pathname: "/login"},
  navigator: {userAgent: "ProbeE2E", platform: "Linux", language: "zh-CN", maxTouchPoints: 0},
  screen: {width: 1280, height: 720, colorDepth: 24},
  history: {pushState() {}, replaceState() {}},
  document: {addEventListener() {}},
  window: {
    addEventListener() {},
    fetch(path, options) {
      if (path !== "/_siteadmin_probe/device") throw new Error("Unexpected browser request");
      const pending = new Promise((resolve, reject) => {
        const transport = input.transport.startsWith("https:") ? https : http;
        const request = transport.request(input.transport + path, {
          method: options.method,
          headers: {...options.headers, Host: input.host, Origin: input.origin, Cookie: input.cookie},
          ...(input.ca ? {ca: fs.readFileSync(input.ca), servername: "newapi.fixture.test"} : {})
        }, response => {
          response.resume();
          response.on("end", () => resolve({status: response.statusCode}));
        });
        request.on("error", reject);
        request.end(options.body);
      });
      captures.push(pending);
      return pending;
    }
  }
};
vm.runInNewContext(input.script, context, {timeout: 1000});
Promise.all(captures).then(responses => {
  if (responses.length !== 1 || responses[0].status !== 204) throw new Error("Device capture failed");
  console.log("Browser script posted device metadata through Nginx.");
}).catch(() => process.exitCode = 1);
"""


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(arguments, *, cwd=None, input_text=None):
    result = subprocess.run(
        arguments, cwd=cwd, input=input_text, text=True, capture_output=True,
        encoding="utf-8", errors="replace", timeout=120, check=False,
    )
    require(result.returncode == 0, "An E2E dependency command failed; raw output was suppressed.")
    return result.stdout


def available_port():
    with socket.socket() as connection:
        connection.bind(("127.0.0.1", 0))
        return connection.getsockname()[1]


def wait_until(check, description, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if check():
                return
        except (OSError, ValueError):
            pass
        time.sleep(0.05)
    raise RuntimeError(description + " did not become ready.")


class FixtureHTTPSConnection(HTTPSConnection):
    def connect(self):
        connection = socket.create_connection(("127.0.0.1", self.port), self.timeout, source_address=self.source_address)
        self.sock = self._context.wrap_socket(connection, server_hostname=self.host)


def entry_connection(port, *, client="127.0.0.1", certificate=None, timeout=8):
    if certificate:
        return FixtureHTTPSConnection(
            "newapi.fixture.test", port, timeout=timeout, source_address=(client, 0),
            context=ssl.create_default_context(cafile=str(certificate)),
        )
    return HTTPConnection("127.0.0.1", port, timeout=timeout, source_address=(client, 0))


def request(port, path, *, host=None, method="GET", body=None, cookie="", client="127.0.0.1", headers=None, certificate=None):
    connection = entry_connection(port, client=client, certificate=certificate)
    final_headers = {"Host": host or "127.0.0.1:" + str(port), "Accept": "text/html"}
    final_headers.update(headers or {})
    if cookie:
        final_headers["Cookie"] = cookie
    if isinstance(body, dict):
        body = json.dumps(body).encode()
        final_headers["Content-Type"] = "application/json"
    try:
        connection.request(method, path, body=body, headers=final_headers)
        response = connection.getresponse()
        return response.status, dict((name.lower(), value) for name, value in response.getheaders()), response.read()
    finally:
        connection.close()


@contextmanager
def running_server(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)


class QuietHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *arguments):
        pass

    def respond(self, value, content_type="application/json", *, status=200):
        body = json.dumps(value).encode() if isinstance(value, dict) else value.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def newapi_handler(fixture):
    class NewAPI(QuietHandler):
        def do_GET(self):
            if self.path == "/api/status":
                self.respond({"success": True, "data": {"turnstile_check": False}})
                return
            if self.path == "/login":
                fixture["html_requests"] += 1
                body = b"<!doctype html><html><head><title>NewAPI fixture</title></head><body>Login</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Content-Security-Policy", "script-src 'none'" if fixture["blocked"] else "default-src 'self'")
                self.send_header("ETag", '"fixture-etag"')
                self.end_headers()
                self.wfile.write(body)
                return
            self.respond({"error": "not found"}, status=404)

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            if self.path == "/api/user/login":
                fixture["auth_requests"].append({
                    "body": body, "host": self.headers.get("Host"),
                    "forwarded": self.headers.get("X-Forwarded-For"),
                    "real_ip": self.headers.get("X-Real-IP"),
                })
                self.respond({"success": True, "data": {
                    "user": {"id": 42, "username": "fixture"},
                    "access_token": "fixture-access-token-secret",
                }})
                return
            if self.path == "/api/user/register":
                fixture["registration_requests"].append(body)
                self.respond({"success": True, "message": ""})
                return
            if self.path == "/v1/chat/completions":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(b"data: first\n\n")
                self.wfile.flush()
                fixture["stream_release"].wait(8)
                self.wfile.write(b"data: second\n\n")
                self.wfile.flush()
                self.close_connection = True
                return
            self.respond({"error": "not found"}, status=404)
    return NewAPI


def collector_handler(secret, observed):
    class Collector(QuietHandler):
        def do_GET(self):
            self.respond({"status": "ok"}, status=200 if self.path == "/api/health" else 404)

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            stamp = self.headers.get("X-Probe-Timestamp", "")
            signature = self.headers.get("X-Probe-Signature", "")
            expected = hmac.new(secret.encode(), stamp.encode() + b"\n/internal/probe/events\n" + body, hashlib.sha256).hexdigest()
            if self.path != "/internal/probe/events" or not hmac.compare_digest(signature, expected):
                self.respond({"success": False}, status=401)
                return
            if abs(int(stamp) - int(time.time())) > 300 or any(value in body for value in (
                b"fixture-password-secret", b"fixture-access-token-secret",
            )):
                self.respond({"success": False}, status=400)
                return
            event = json.loads(body)
            observed.append(event)
            self.respond({"success": True, "event_id": event["id"]})
    return Collector


def snapshot(directory):
    return {str(path.relative_to(directory)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in directory.rglob("*") if path.is_file()}


class ProbeProcess:
    def __init__(self, binary, root, collector_port, saved_config):
        self.binary, self.root, self.collector_port = binary, root, collector_port
        self.saved_config = saved_config
        self.process = None
        self.generation = 0

    def start(self, helper):
        self.stop()
        _lines, values = helper.read_env(self.root / ".env")
        environment = dict(os.environ, **values)
        environment.update(
            PROBE_LISTEN="127.0.0.1:" + values["PROBE_HOST_PORT"],
            SITEADMIN_ORIGIN="http://127.0.0.1:" + str(self.collector_port),
            SITEADMIN_CONFIG_FILE=str(self.saved_config),
            PROBE_DATA_DIR=str(self.root / "probe-data"),
        )
        self.process = subprocess.Popen([str(self.binary)], env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.generation += 1
        wait_until(
            lambda: self.process.poll() is None and request(int(values["PROBE_HOST_PORT"]), "/_siteadmin_probe/healthz")[0] == 200,
            "Native Go probe",
        )

    def identity(self):
        require(self.process is not None and self.process.poll() is None, "Probe process is not running.")
        return "native:" + str(self.process.pid) + ":" + str(self.generation)

    def stop(self):
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)


def exercise(go, nginx, node, *, openssl=None):
    specification = importlib.util.spec_from_file_location("probe_e2e_routing", SCRIPTS / "probe-routing.py")
    routing = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = routing
    specification.loader.exec_module(routing)
    with tempfile.TemporaryDirectory(prefix="yunlan-real-injection-") as temporary:
        base = Path(temporary)
        root, newapi, nginx_root = base / "yunlan", base / "newapi", base / "nginx"
        for path in (root, newapi, nginx_root, nginx_root / "logs"):
            path.mkdir()
        for filename, content in (
            ("main.go", "original NewAPI fixture source\n"), ("compose.yaml", "original NewAPI fixture deployment\n"),
            (".env", "original NewAPI fixture settings\n"), ("newapi.sqlite", "original database fixture\n"),
        ):
            (newapi / filename).write_text(content, encoding="utf-8")
        original_newapi = snapshot(newapi)
        secret = secrets.token_urlsafe(32)
        events = []
        fixture = {
            "blocked": False, "html_requests": 0, "auth_requests": [], "registration_requests": [],
            "stream_release": threading.Event(),
        }
        probe = None
        nginx_process = None
        with running_server(newapi_handler(fixture)) as upstream, running_server(collector_handler(secret, events)) as collector:
            upstream_origin = "http://127.0.0.1:" + str(upstream.server_port)
            entry_port, probe_port = available_port(), available_port()
            host = "newapi.fixture.test:" + str(entry_port)
            scheme = "https" if openssl else "http"
            public_origin = scheme + "://" + host
            certificate, tls_configuration = None, ""
            if openssl:
                certificate, key = nginx_root / "certificate.pem", nginx_root / "key.pem"
                run([
                    openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=newapi.fixture.test",
                    "-addext", "subjectAltName=DNS:newapi.fixture.test",
                    "-keyout", str(key), "-out", str(certificate),
                ])
                tls_configuration = "    ssl_certificate " + str(certificate) + ";\n    ssl_certificate_key " + str(key) + ";\n"

            def entry_request(path, **kwargs):
                return request(entry_port, path, host=host, certificate=certificate, **kwargs)

            nginx_configuration = nginx_root / "nginx.conf"
            original_nginx = (
                "worker_processes 1;\n"
                "daemon off;\n"
                "pid " + str(nginx_root / "logs/nginx.pid") + ";\n"
                "error_log " + str(nginx_root / "logs/error.log") + ";\n"
                "events { worker_connections 64; }\n"
                "http { access_log off;\n"
                "  client_body_temp_path " + str(nginx_root / "body") + ";\n"
                "  proxy_temp_path " + str(nginx_root / "proxy") + ";\n"
                "  server {\n"
                "    listen 127.0.0.1:" + str(entry_port) + (" ssl" if certificate else "") + ";\n"
                "    server_name newapi.fixture.test;\n"
                + tls_configuration +
                "    location / {\n"
                "      proxy_pass " + upstream_origin + ";\n"
                "      proxy_http_version 1.1;\n"
                "      proxy_buffering off;\n"
                "      proxy_read_timeout 10s;\n"
                "    }\n"
                "  }\n"
                "}\n"
            ).encode()
            nginx_configuration.write_bytes(original_nginx)
            wrapper = base / "fixture-nginx"
            wrapper.write_text(
                "#!/bin/sh\nexec " + shlex.quote(nginx) + " -p " + shlex.quote(str(nginx_root))
                + " -c " + shlex.quote(str(nginx_configuration)) + ' "$@"\n', encoding="utf-8",
            )
            wrapper.chmod(0o700)
            values = {
                "APP_MODE": "live", "LOGIN_PROBE_ENABLED": "true", "PROBE_AUTO_INJECT": "true",
                "NEWAPI_UPSTREAM": public_origin, "PROBE_ENTRY_ORIGIN": public_origin,
                "PROBE_NGINX_CONF": str(nginx_configuration), "PROBE_BIND_ADDRESS": "127.0.0.1",
                "PROBE_HOST_PORT": str(probe_port), "PROBE_SHARED_SECRET": secret,
                "PROBE_TRUSTED_PROXIES": "",
            }
            (root / ".env").write_text("".join(key + "=" + value + "\n" for key, value in values.items()), encoding="utf-8")
            saved_config = root / "connections.json"
            saved_config.write_text(json.dumps({"values": {"NEWAPI_UPSTREAM": public_origin}}), encoding="utf-8")
            original_saved_config = saved_config.read_bytes()
            binary = base / "login-probe"
            run([go, "build", "-o", str(binary), "."], cwd=REPOSITORY / "login-probe")
            probe = ProbeProcess(binary, root, collector.server_port, saved_config)
            try:
                nginx_process = subprocess.Popen([str(wrapper)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                wait_until(lambda: entry_request("/login")[0] == 200, "Nginx entry")
                with ExitStack() as discovery:
                    if certificate:
                        discovery.enter_context(patch.dict(os.environ, {"SSL_CERT_FILE": str(certificate)}))
                    discovery.enter_context(patch.object(routing, "nginx_executable", return_value=str(wrapper)))
                    discovery.enter_context(patch.object(routing, "upstream_details", return_value=(upstream_origin, [upstream_origin], [str(newapi)])))
                    discovery.enter_context(patch.object(routing, "probe_generation", side_effect=probe.identity))
                    helper = routing.configuration_helper()
                    discovery.enter_context(patch.object(
                        helper, "saved_workspace_connections",
                        side_effect=lambda: json.loads(saved_config.read_text(encoding="utf-8"))["values"],
                    ))
                    discovery.enter_context(patch.object(routing, "configuration_helper", return_value=helper))

                    def action(name, expected=0):
                        result = routing.main(["--root", str(root), "--action", name])
                        require(result == expected, "Real routing action " + name + " returned an unexpected result.")

                    action("prepare")
                    probe.start(helper)
                    require(nginx_configuration.read_bytes() == original_nginx, "Preparing routing changed the entry.")
                    action("apply")
                    _lines, current = helper.read_env(root / ".env")
                    trust = [ipaddress.ip_network(value) for value in current["PROBE_TRUSTED_PROXIES"].split(",")]
                    require(len(trust) == 1 and trust[0].prefixlen == trust[0].max_prefixlen, "Routing trusted a broad proxy network.")
                    require(str(trust[0].network_address) == "127.0.0.1", "Unexpected fixture proxy peer.")
                    probe.start(helper)
                    action("verify")
                    status, _headers, peer_body = entry_request(
                        "/_siteadmin_probe/peer", client="127.0.0.2",
                        headers={"X-Siteadmin-Probe": secret, "X-Forwarded-For": "203.0.113.99"},
                    )
                    peer = json.loads(peer_body)
                    require(
                        status == 200 and peer.get("peer_ip") == "127.0.0.1" and peer.get("trusted_proxy") is True,
                        "Routed Nginx peer did not match the loaded exact proxy trust.",
                    )
                    status, headers, html = entry_request("/login")
                    require(status == 200 and headers.get("x-siteadmin-probe") == "active", "Public entry lacks the probe marker.")
                    require(headers.get("x-siteadmin-probe-device") == "enabled" and b"/_siteadmin_probe/agent.js" in html, "Public HTML was not injected.")
                    require(headers.get("content-security-policy") == "default-src 'self'", "Upstream CSP changed.")
                    cookie_jar = SimpleCookie()
                    cookie_jar.load(headers.get("set-cookie", ""))
                    require("__siteadmin_browser" in cookie_jar, "Public entry did not create a signed browser cookie.")
                    require(
                        bool(cookie_jar["__siteadmin_browser"]["secure"]) == bool(certificate),
                        "Trusted HTTPS offload did not preserve cookie security.",
                    )
                    cookie = "__siteadmin_browser=" + cookie_jar["__siteadmin_browser"].value
                    status, _headers, script = entry_request("/_siteadmin_probe/agent.js", cookie=cookie)
                    require(status == 200 and b"/_siteadmin_probe/device" in script, "Injected agent script was not served.")
                    run([node, "-e", DEVICE_BROWSER], input_text=json.dumps({
                        "script": script.decode(), "origin": public_origin, "host": host, "cookie": cookie,
                        "transport": scheme + "://127.0.0.1:" + str(entry_port),
                        "ca": str(certificate) if certificate else "",
                    }))
                    payload = {"username": "fixture", "password": "fixture-password-secret"}
                    status, headers, body = entry_request(
                        "/api/user/login", method="POST", body=payload, cookie=cookie,
                        client="127.0.0.2", headers={"X-Forwarded-For": "203.0.113.99", "X-Real-IP": "203.0.113.98"},
                    )
                    require(status == 200 and json.loads(body)["success"], "Login transport changed its upstream result.")
                    wait_until(lambda: len(events) == 1, "Signed observation delivery")
                    event = events[0]
                    require(event["source"] == "login" and event["result"] == "success" and event["user_id"] == 42, "Authentication observation is incorrect.")
                    require(event["ip"] == "127.0.0.2" and event["peer_ip"] == "127.0.0.1", "Forwarded client attribution trusted a forged IP.")
                    require(event["metadata"]["ip_source"] == "trusted_proxy", "Loaded exact proxy trust was not used.")
                    require(event["device"].get("browser") == "ProbeE2E", "Browser device metadata was not associated.")
                    require(fixture["auth_requests"][0]["host"] == host, "Public host changed while forwarding to the direct origin.")
                    require(json.loads(fixture["auth_requests"][0]["body"]) == payload, "Upstream authentication request changed.")
                    registration = {"username": "new-fixture", "password": "fixture-password-secret"}
                    status, _headers, body = entry_request(
                        "/api/user/register", method="POST", body=registration,
                        cookie=cookie, client="127.0.0.2",
                        headers={"X-Forwarded-For": "203.0.113.99"},
                    )
                    require(status == 200 and json.loads(body)["success"], "Registration transport changed its upstream result.")
                    wait_until(lambda: len(events) == 2, "Signed registration observation delivery")
                    registration_event = next(event for event in events if event["source"] == "registration")
                    require(
                        registration_event["result"] == "success" and registration_event["claimed_account"] == "new-fixture"
                        and registration_event["user_id"] == 0 and registration_event["ip"] == "127.0.0.2",
                        "Registration observation invented identity or used a forged client address.",
                    )
                    require(
                        json.loads(fixture["registration_requests"][0]) == registration,
                        "Upstream registration request changed.",
                    )
                    connection = entry_connection(entry_port, certificate=certificate, timeout=3)
                    try:
                        connection.request("POST", "/v1/chat/completions", body=b"{}", headers={"Host": host, "Content-Type": "application/json"})
                        response = connection.getresponse()
                        require(response.status == 200 and response.readline() == b"data: first\n", "SSE first chunk was buffered.")
                        require(not fixture["stream_release"].is_set(), "SSE verification did not observe an incomplete stream.")
                    finally:
                        fixture["stream_release"].set()
                        connection.close()
                    require(saved_config.read_bytes() == original_saved_config, "Saved public NewAPI origin changed.")
                    require(snapshot(newapi) == original_newapi, "NewAPI project fixture changed.")
                    action("rollback")
                    require(nginx_configuration.read_bytes() == original_nginx, "Explicit rollback did not restore exact Nginx bytes.")
                    wait_until(lambda: entry_request("/login")[1].get("x-siteadmin-probe") is None, "Restored direct entry")
                    fixture["blocked"] = True
                    action("prepare")
                    action("apply", expected=1)
                    state = routing.read_state(root)
                    require(state.get("status") == "rolled_back", "Blocked CSP did not trigger automatic rollback.")
                    require(nginx_configuration.read_bytes() == original_nginx, "Failed injection did not restore exact Nginx bytes.")
                    require(snapshot(newapi) == original_newapi and saved_config.read_bytes() == original_saved_config, "Rollback modified NewAPI source or saved public settings.")
                    require(len(events) == 2, "Route verification fabricated authentication observations.")
                    print(scheme.upper() + " probe injection E2E passed: real Nginx apply/reload, HTML/agent/cookie, routed exact proxy trust, signed login/registration, forged-IP rejection, SSE and rollback.")
                    print("NewAPI source/config/database fixture hashes and saved public origin remained unchanged.")
            finally:
                fixture["stream_release"].set()
                if probe:
                    probe.stop()
                if nginx_process and nginx_process.poll() is None:
                    nginx_process.terminate()
                    try:
                        nginx_process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        nginx_process.kill()
                        nginx_process.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", default=shutil.which("go"))
    parser.add_argument("--nginx", default=shutil.which("nginx"))
    parser.add_argument("--node", default=shutil.which("node"))
    parser.add_argument("--https", action="store_true", help="Verify TLS termination with a locally trusted fixture certificate.")
    parser.add_argument("--openssl", default=shutil.which("openssl"))
    options = parser.parse_args()
    if not sys.platform.startswith("linux"):
        parser.error("This E2E requires Linux; it does not substitute mocked Nginx execution.")
    if not all((options.go, options.nginx, options.node)):
        parser.error("Go, Nginx and Node.js are required.")
    if options.https and not options.openssl:
        parser.error("The HTTPS fixture requires OpenSSL.")
    exercise(options.go, options.nginx, options.node, openssl=options.openssl if options.https else None)


if __name__ == "__main__":
    main()
