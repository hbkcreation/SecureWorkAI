"""HTTPS transport. The profile carries one trusted public certificate only."""

import http.client
import ipaddress
import json
import os
import secrets
import ssl
import time
from hashlib import sha256
from pathlib import Path


def home():
    return Path(os.environ.get("LOCALAPPDATA", Path.home())) / "SecureWorkAI" / "Team"


def read_profile(path):
    data = json.loads(Path(path).read_bytes())
    host = str(ipaddress.IPv4Address(data["host"]))
    port = int(data["port"])
    pem = data["certificate"]
    if not 1 <= port <= 65535 or pem.count("-----BEGIN") != 1:
        raise ValueError()
    fingerprint = sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
    return dict(host=host, port=port, certificate=pem), fingerprint


def enroll(root, profile, expected=None):
    data, fingerprint = read_profile(profile)
    if expected is not None and fingerprint != expected:
        raise ValueError("Profile changed")
    root.mkdir(parents=True, exist_ok=True)
    path = root / (fingerprint + ".key")
    if not path.exists():
        with path.open("x") as f:
            f.write(secrets.token_hex(32))
    (root / "join.json").write_text(json.dumps(data))
    return path.read_text()


class Refused(Exception):
    pass


class Client:
    def __init__(self, root):
        profile, self.pin = read_profile(root / "join.json")
        self.host, self.port = profile["host"], profile["port"]
        self.device = (root / (self.pin + ".key")).read_text()
        self.device_id = sha256(self.device.encode()).hexdigest()
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.ctx.load_verify_locations(cadata=profile["certificate"])
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self.access = self.refresh = ""

    def request(self, op, **fields):
        if (
            self.access
            and op not in ("login", "refresh")
            and time.monotonic() >= self.next_rotation
        ):
            self.request("refresh", refresh=self.refresh)
        conn = http.client.HTTPSConnection(
            self.host, self.port, timeout=6, context=self.ctx
        )
        try:
            conn.connect()
            if sha256(conn.sock.getpeercert(True)).hexdigest() != self.pin:
                raise ssl.SSLError("Server identity changed")
            body = json.dumps(dict(fields, device=self.device, access=self.access))
            conn.request(
                "POST", "/v2/" + op, body, {"Content-Type": "application/json"}
            )
            response = conn.getresponse()
            if response.status not in (200, 403):
                raise OSError("Service unavailable")
            data = json.loads(response.read(4194304))
            if "error" in data:
                raise Refused(data["error"])
            if op in ("login", "refresh"):
                self.next_rotation = time.monotonic() + 480
                self.access, self.refresh = data["access"], data["refresh"]
            return data
        finally:
            conn.close()
