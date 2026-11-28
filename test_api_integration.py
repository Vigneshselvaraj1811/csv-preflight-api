import base64
import json
import os
import socket
import subprocess
import sys
import time
import unittest
import urllib.error
import urllib.request


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def call(base, method, path, data=None, headers=None):
    request = urllib.request.Request(base + path, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            raw = response.read()
            return response.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as error:
        raw = error.read()
        error.close()
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = raw.decode(errors="replace")
        return error.code, parsed


def raw_status(base, path, headers, content_length=None, body=""):
    host_port = base.split("://", 1)[1]
    host, port = host_port.split(":")
    lines = [f"POST {path} HTTP/1.1", f"Host: {host_port}", "Connection: close"]
    for key, value in headers.items():
        lines.append(f"{key}: {value}")
    if content_length is not None:
        lines.append(f"Content-Length: {content_length}")
    request = ("\r\n".join(lines) + "\r\n\r\n" + body).encode("latin-1")
    with socket.create_connection((host, int(port)), timeout=10) as connection:
        connection.sendall(request)
        data = b""
        while b"\r\n" not in data:
            chunk = connection.recv(4096)
            if not chunk:
                break
            data += chunk
    return int(data.split(b"\r\n", 1)[0].split()[1])


class ApiIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.secret = "secret123"
        cls.process, cls.base = start_server({"RAPIDAPI_PROXY_SECRET": cls.secret})
        cls.authed = {"Content-Type": "text/csv", "X-RapidAPI-Proxy-Secret": cls.secret}
        cls.authed_json = {"Content-Type": "application/json", "X-RapidAPI-Proxy-Secret": cls.secret}

    @classmethod
    def tearDownClass(cls):
        stop_server(cls.process)

    def test_health(self):
        status, body = call(self.base, "GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "ok")

    def test_proxy_secret_blocks_direct_calls(self):
        status, body = call(self.base, "POST", "/v1/preflight", b"id\n1\n", {"Content-Type": "text/csv"})
        self.assertEqual(status, 403)
        self.assertEqual(body["detail"], "invalid proxy secret")

    def test_non_ascii_proxy_header_returns_403(self):
        status = raw_status(
            self.base,
            "/v1/preflight",
            {"Content-Type": "text/csv", "X-RapidAPI-Proxy-Secret": "\xff"},
            content_length=6,
            body="id\n1\n",
        )
        self.assertEqual(status, 403)

    def test_raw_csv_preflight(self):
        status, body = call(self.base, "POST", "/v1/preflight", b"id,email\n1,a@example.com\n2,b@example.com\n", self.authed)
        self.assertEqual(status, 200)
        self.assertEqual(body["verdict"], "pass")
        self.assertEqual(body["summary"]["rows"], 2)

    def test_schema_validation(self):
        payload = {
            "csv": "id,email\n1,not-an-email\n",
            "schema": {
                "columns": {
                    "id": {"type": "integer", "required": True},
                    "email": {"type": "email", "required": True},
                }
            },
        }
        status, body = call(self.base, "POST", "/v1/preflight", json.dumps(payload).encode(), self.authed_json)
        self.assertEqual(status, 200)
        self.assertEqual(body["verdict"], "fail")
        self.assertIn("invalid_type", [item["code"] for item in body["issues"]])

    def test_schema_compare(self):
        payload = {
            "source": {"user_id": "integer", "email": "email"},
            "target": {"userId": "string", "email": "email", "phone": "string"},
        }
        status, body = call(self.base, "POST", "/v1/schema/compare", json.dumps(payload).encode(), self.authed_json)
        self.assertEqual(status, 200)
        self.assertEqual(len(body["renamed"]), 1)
        self.assertEqual(len(body["type_conflicts"]), 1)

    def test_invalid_json(self):
        status, body = call(self.base, "POST", "/v1/preflight", b"not json", self.authed_json)
        self.assertEqual(status, 400)
        self.assertEqual(body["detail"], "invalid json body")

    def test_empty_csv(self):
        status, body = call(self.base, "POST", "/v1/preflight", b"", self.authed)
        self.assertEqual(status, 400)

    def test_semicolon_delimiter(self):
        status, body = call(self.base, "POST", "/v1/preflight", b"id;name\n1;A\n", self.authed)
        self.assertEqual(status, 200)
        self.assertEqual(body["detected"]["delimiter"], ";")
        self.assertEqual(body["verdict"], "pass")

    def test_utf8_bom(self):
        status, body = call(self.base, "POST", "/v1/preflight", b"\xef\xbb\xbfid,name\n1,A\n", self.authed)
        self.assertEqual(status, 200)
        self.assertTrue(body["detected"]["bom"])

    def test_cp1252_fallback(self):
        status, body = call(self.base, "POST", "/v1/preflight", b"id,name\n1,\xff\n", self.authed)
        self.assertEqual(status, 200)
        self.assertEqual(body["detected"]["encoding"], "cp1252")

    def test_formula_injection(self):
        status, body = call(self.base, "POST", "/v1/preflight", b"id,name\n=cmd|A\n", self.authed)
        self.assertEqual(status, 200)
        self.assertIn("formula_injection_risk", [item["code"] for item in body["issues"]])

    def test_negative_formula_injection(self):
        status, body = call(self.base, "POST", "/v1/preflight", b"id,name\n-2+3+cmd|' /C calc'!A0\n", self.authed)
        self.assertEqual(status, 200)
        self.assertIn("formula_injection_risk", [item["code"] for item in body["issues"]])

    def test_oversized_csv_declared_length(self):
        status = raw_status(
            self.base,
            "/v1/preflight",
            self.authed,
            content_length=2 * 1024 * 1024 + 1,
        )
        self.assertEqual(status, 413)

    def test_oversized_schema_compare(self):
        status = raw_status(
            self.base,
            "/v1/schema/compare",
            self.authed_json,
            content_length=256 * 1024 + 1,
        )
        self.assertEqual(status, 413)

    def test_surrogate_csv_returns_400(self):
        payload = json.dumps({"csv": "\ud800"})
        status, body = call(self.base, "POST", "/v1/preflight", payload.encode(), self.authed_json)
        self.assertEqual(status, 400)

    def test_unsupported_content_type_returns_415(self):
        status, body = call(self.base, "POST", "/v1/preflight", b"--x--\r\n", {"Content-Type": "multipart/form-data; boundary=x", "X-RapidAPI-Proxy-Secret": self.secret})
        self.assertEqual(status, 415)

    def test_invalid_schema_shape_returns_400(self):
        payload = json.dumps({"csv": "id\n1\n", "schema": {"required": 5}})
        status, body = call(self.base, "POST", "/v1/preflight", payload.encode(), self.authed_json)
        self.assertEqual(status, 400)

    def test_too_many_columns_returns_400(self):
        payload = (",".join(f"c{index}" for index in range(1001)) + "\n").encode()
        status, body = call(self.base, "POST", "/v1/preflight", payload, self.authed)
        self.assertEqual(status, 400)

    def test_malformed_quoted_csv_returns_400(self):
        status, body = call(self.base, "POST", "/v1/preflight", b"id,name\n1,\"unterminated\n", self.authed)
        self.assertEqual(status, 400)

    def test_large_schema_field_returns_413(self):
        payload = json.dumps({"csv": "id\n1\n", "schema": {"columns": {"x": "x" * 300000}}})
        status, body = call(self.base, "POST", "/v1/preflight", payload.encode(), self.authed_json)
        self.assertEqual(status, 413)

    def test_invalid_max_rows_returns_400(self):
        payload = json.dumps({"csv": "id\n1\n", "options": {"max_rows": 0}})
        status, body = call(self.base, "POST", "/v1/preflight", payload.encode(), self.authed_json)
        self.assertEqual(status, 400)

    def test_openapi_documents_body(self):
        status, body = call(self.base, "GET", "/openapi.json")
        self.assertEqual(status, 200)
        self.assertIn("requestBody", body["paths"]["/v1/preflight"]["post"])
        self.assertIn("requestBody", body["paths"]["/v1/schema/compare"]["post"])

    def test_both_csv_fields_returns_400(self):
        payload = json.dumps({"csv": "id\n1\n", "csv_base64": "aWQKMQo="})
        status, body = call(self.base, "POST", "/v1/preflight", payload.encode(), self.authed_json)
        self.assertEqual(status, 400)

    def test_wrapped_base64_is_accepted(self):
        encoded = base64.b64encode(b"id,name\n1,A\n").decode()
        wrapped = "\n".join(encoded[index:index + 8] for index in range(0, len(encoded), 8))
        status, body = call(self.base, "POST", "/v1/preflight", json.dumps({"csv_base64": wrapped}).encode(), self.authed_json)
        self.assertEqual(status, 200)
        self.assertEqual(body["verdict"], "pass")

    def test_invalid_schema_type_returns_400(self):
        payload = json.dumps({"csv": "id\n1\n", "schema": {"columns": {"id": "not_a_type"}}})
        status, body = call(self.base, "POST", "/v1/preflight", payload.encode(), self.authed_json)
        self.assertEqual(status, 400)

    def test_compare_requires_json_content_type(self):
        payload = json.dumps({"source": [], "target": []}).encode()
        status, body = call(self.base, "POST", "/v1/schema/compare", payload, {"Content-Type": "text/plain", "X-RapidAPI-Proxy-Secret": self.secret})
        self.assertEqual(status, 415)

    def test_undefined_cp1252_byte_is_replaced(self):
        status, body = call(self.base, "POST", "/v1/preflight", b"id,name\n1,\x81\n", self.authed)
        self.assertEqual(status, 200)
        self.assertEqual(body["detected"]["encoding"], "cp1252")

    def test_fail_closed_without_secret(self):
        process, base = start_server({})
        try:
            status, body = call(base, "POST", "/v1/preflight", b"id\n1\n", {"Content-Type": "text/csv"})
            self.assertEqual(status, 503)
            self.assertEqual(body["detail"], "proxy secret not configured")
        finally:
            stop_server(process)

    def test_dev_secret_works(self):
        process, base = start_server({"RAPIDAPI_PROXY_SECRET": "dev"})
        try:
            status, body = call(base, "POST", "/v1/preflight", b"id\n1\n", {"Content-Type": "text/csv", "X-RapidAPI-Proxy-Secret": "dev"})
            self.assertEqual(status, 200)
            self.assertEqual(body["verdict"], "pass")
        finally:
            stop_server(process)


def start_server(overrides):
    env = os.environ.copy()
    env.pop("RAPIDAPI_PROXY_SECRET", None)
    env.update(overrides)
    port = free_port()
    process = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    base = f"http://127.0.0.1:{port}"
    for _ in range(60):
        try:
            status, body = call(base, "GET", "/health")
            if status == 200 and body.get("status") == "ok":
                return process, base
        except Exception:
            time.sleep(0.1)
    stop_server(process)
    raise RuntimeError("server did not start")


def stop_server(process):
    process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()


if __name__ == "__main__":
    unittest.main()
