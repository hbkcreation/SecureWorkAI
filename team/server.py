"""First-run and HTTPS service for a small, private LAN."""

import ipaddress
import json
import os
import ssl
import sys
from datetime import datetime, timedelta, timezone
from getpass import getpass

import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .api import bootstrap, create_app, name, require
from .client import enroll, home, read_profile
from .store import Store


def certificate(host):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name(
        [x509.NameAttribute(x509.NameOID.COMMON_NAME, "SecureWork Team")]
    )
    today = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(today - timedelta(minutes=10))
        .not_valid_after(today + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address(host))]),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )


def database(root, url):
    if url and not url.startswith("postgresql://"):
        raise ValueError("Use a PostgreSQL URL")
    return Store(url or root / "Server" / "lab.sqlite3")


def setup(root, host, port, username, pw, url=""):
    ip = ipaddress.IPv4Address(host)
    require(
        ip.is_loopback
        or any(
            ip in ipaddress.ip_network(n)
            for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        ),
        "Use a private address",
    )
    require(
        1024 <= port <= 65535
        and len(pw) <= 128
        and len(pw) >= 12
        and pw.strip()
        and pw.isprintable()
    )
    name(username)
    folder = root / "Server"
    require(
        not (root / "Client" / "join.json").exists(), "Client profile already exists"
    )
    pem, key = certificate(host)
    db = database(root, url)
    if url:
        with db.tx() as t:
            require(
                not t.one("SELECT to_regclass('sw_people') AS existing")["existing"],
                "Use an empty Team database",
            )
    folder.mkdir(parents=True, exist_ok=False)
    db.initialize()
    (folder / "server.key").write_bytes(key)
    (folder / "server.pem").write_text(pem, encoding="ascii")
    profile = folder / "join.json"
    profile.write_text(json.dumps(dict(host=host, port=port, certificate=pem)))
    device = enroll(root / "Client", profile)
    bootstrap(db, username, pw, device)
    with db.tx() as t:
        t.run("CREATE TABLE sw_server_identity (pin TEXT PRIMARY KEY)")
        t.run("INSERT INTO sw_server_identity VALUES(?)", read_profile(profile)[1])
    (folder / "backend").write_text("postgres" if url else "lab")
    return profile


def server(root, url=""):
    folder = root / "Server"
    profile, pin = read_profile(folder / "join.json")
    require(
        (folder / "backend").read_text() == ("postgres" if url else "lab"),
        "Database type changed",
    )
    db = database(root, url)
    with db.tx() as t:
        require(
            t.one("SELECT pin FROM sw_server_identity WHERE pin=?", pin)
            and t.one("SELECT version FROM sw_team_version") == {"version": 1},
            "Wrong database",
        )
    require(
        ssl.PEM_cert_to_DER_cert((folder / "server.pem").read_text())
        == ssl.PEM_cert_to_DER_cert(profile["certificate"])
    )
    return uvicorn.Server(
        uvicorn.Config(
            create_app(db),
            host=profile["host"],
            port=profile["port"],
            ssl_certfile=str(folder / "server.pem"),
            ssl_keyfile=str(folder / "server.key"),
            access_log=False,
            proxy_headers=False,
            server_header=False,
            ws="none",
            limit_concurrency=48,
            timeout_keep_alive=5,
            log_level="warning",
        )
    )


def main(action):
    root = home()
    url = os.environ.get("SECUREWORK_TEAM_DATABASE_URL", "")
    if action == "--init":
        print("Using PostgreSQL" if url else "Using private SQLite lab database")
        host = (
            input("Server private IPv4 address [127.0.0.1 for this PC only] ").strip()
            or "127.0.0.1"
        )
        user = input("New Team administrator username ").strip()
        pw = getpass("New password (12-128 characters) ")
        if pw != getpass("Repeat password "):
            raise SystemExit("Passwords did not match.")
        profile = setup(root, host, 8743, user, pw, url)
        print("Share only", profile)
        print("Verify SHA-256", read_profile(profile)[1])
        print("Start with --server, then open Team in another window.")
    elif action == "--server":
        instance = server(root, url)
        print(
            "Starting HTTPS on",
            instance.config.host,
            instance.config.port,
            "Press Ctrl+C to stop.",
        )
        instance.run()
    else:
        raise SystemExit("Use --init or --server")


if __name__ == "__main__":
    main(sys.argv[1])
