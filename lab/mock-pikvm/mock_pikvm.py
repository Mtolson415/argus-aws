#!/usr/bin/env python3
"""Mock PiKVM appliance API for the OOB lab (mTLS protected).

Simulates the control surface of an IP-KVM appliance in the cloud without physical
hardware: encrypted HTTPS console, HID input, power control, screen capture. The
real-world device is a PiKVM/JetKVM with HDMI capture, USB HID, and ATX power
control; this service maps 1:1 to those APIs.

Transport security:
  - TLS 1.2+ with a server certificate issued by the lab internal CA
  - mutual TLS: client certificates are required and the client CN must be allowlisted
  - every request is appended as JSONL to OOB_AUDIT_LOG (shipped to CloudWatch Logs)
"""
from __future__ import annotations

import json
import os
import ssl
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = os.environ.get("OOB_MOCK_HOST", "127.0.0.1")
PORT = int(os.environ.get("OOB_MOCK_PORT", "8443"))
PKI_DIR = os.environ.get("OOB_PKI_DIR", "/opt/oob/pki")
AUDIT_LOG = os.environ.get("OOB_AUDIT_LOG", "/var/log/oob/mock-pikvm.log")
ALLOWED_CLIENT_CNS = {
    cn.strip()
    for cn in os.environ.get("OOB_ALLOWED_CLIENT_CNS", "operator").split(",")
    if cn.strip()
}

TLS_CERT = os.path.join(PKI_DIR, "server", "server.crt")
TLS_KEY = os.path.join(PKI_DIR, "server", "server.key")
CA_CERT = os.path.join(PKI_DIR, "ca", "ca.crt")

STARTED = time.time()
POWER_STATE = {"power": "on"}
_AUDIT_LOCK = threading.Lock()


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def write_audit(record: dict) -> None:
    line = json.dumps(record, separators=(",", ":"), default=str)
    with _AUDIT_LOCK:
        with open(AUDIT_LOG, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")


def peer_cn(handler: BaseHTTPRequestHandler) -> str | None:
    try:
        cert = handler.connection.getpeercert()
    except Exception:
        return None
    if not cert:
        return None
    for rdn in cert.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return value
    return None


class MockPikvmHandler(BaseHTTPRequestHandler):
    server_version = "MockPiKVM/1.0"

    def log_message(self, fmt, *args):  # silence default stderr request logging
        return

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0 or length > 65536:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}
        return data if isinstance(data, dict) else {}

    def _audit(self, cn: str | None, status: int, extra: dict | None = None) -> None:
        record = {
            "ts": utc_now(),
            "event_type": "mock_pikvm_request",
            "client_cn": cn,
            "method": self.command,
            "path": self.path,
            "status": status,
            "remote_addr": self.client_address[0] if self.client_address else None,
        }
        if extra:
            record.update(extra)
        write_audit(record)

    def _dispatch(self, method: str) -> None:
        cn = peer_cn(self)
        if cn not in ALLOWED_CLIENT_CNS:
            self._audit(cn, 403)
            self._send_json(403, {"error": "client certificate CN not authorized"})
            return

        if method == "GET" and self.path == "/api/status":
            self._audit(cn, 200)
            self._send_json(
                200,
                {
                    "device": "mock-pikvm",
                    "model": "ec2-simulated",
                    "power": POWER_STATE["power"],
                    "hdmi_capture": "ready",
                    "usb_hid": "ready",
                    "webcam": "simulated",
                    "uptime_s": round(time.time() - STARTED, 1),
                },
            )
            return

        if method == "GET" and self.path == "/api/screen":
            self._audit(cn, 200)
            svg = (
                '<svg xmlns="http://www.w3.org/2000/svg" width="640" height="360">'
                '<rect width="100%" height="100%" fill="#0b1220"/>'
                '<text x="50%" y="50%" fill="#38bdf8" font-family="monospace" font-size="28" '
                'text-anchor="middle">MOCK PIKVM SCREEN</text></svg>'
            )
            body = svg.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "image/svg+xml")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if method == "POST" and self.path == "/api/power":
            payload = self._read_json()
            action = payload.get("action")
            if action not in {"on", "off", "reset"}:
                self._audit(cn, 400, {"body": payload})
                self._send_json(400, {"error": "action must be one of: on, off, reset"})
                return
            POWER_STATE["power"] = "on" if action == "reset" else action
            self._audit(cn, 200, {"body": payload})
            self._send_json(200, {"ok": True, "action": action, "power": POWER_STATE["power"]})
            return

        if method == "POST" and self.path == "/api/hid":
            payload = self._read_json()
            if not ("keys" in payload or "text" in payload):
                self._audit(cn, 400, {"body": payload})
                self._send_json(400, {"error": "provide 'keys' (list) or 'text' (string)"})
                return
            self._audit(cn, 200, {"body": payload})
            self._send_json(200, {"ok": True, "accepted": True})
            return

        self._audit(cn, 404)
        self._send_json(404, {"error": "not found"})

    def do_GET(self):  # noqa: N802
        self._dispatch("GET")

    def do_POST(self):  # noqa: N802
        self._dispatch("POST")


def build_ssl_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=TLS_CERT, keyfile=TLS_KEY)
    ctx.load_verify_locations(cafile=CA_CERT)
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def main() -> int:
    server = ThreadingHTTPServer((HOST, PORT), MockPikvmHandler)
    server.socket = build_ssl_context().wrap_socket(server.socket, server_side=True)
    print(f"[mock-pikvm] listening on https://{HOST}:{PORT} (mTLS required)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
