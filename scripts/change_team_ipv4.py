"""Offline address change for an initialized SecureWork Team SQLite server."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import sqlite3
import ssl
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization


def check(condition, message):
    if not condition:
        raise ValueError(message)


def profile(path):
    data = json.loads(path.read_bytes())
    der = ssl.PEM_cert_to_DER_cert(data["certificate"])
    return data, hashlib.sha256(der).hexdigest()


def replace(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fsync(tmp.fileno())
    try:
        os.replace(tmp.name, path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def validate_tls(cert_path, key_path, host):
    # Prove both hostname and trust using a local, in-memory TLS handshake.
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.load_verify_locations(cafile=str(cert_path))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert_path, key_path)
    to_server, to_client = ssl.MemoryBIO(), ssl.MemoryBIO()
    a = client.wrap_bio(to_client, to_server, server_hostname=host)
    b = server.wrap_bio(to_server, to_client, server_side=True)
    for _ in range(10):
        done = 0
        for peer in (a, b):
            try:
                peer.do_handshake()
                done += 1
            except ssl.SSLWantReadError:
                pass
        if done == 2:
            return
    raise RuntimeError("TLS negotiation incomplete")


def reissue(cert, key_path, ip):
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    current = datetime.now(timezone.utc)
    result = (
        x509.CertificateBuilder()
        .subject_name(cert.subject)
        .issuer_name(cert.subject)
        .public_key(cert.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(current - timedelta(minutes=10))
        .not_valid_after(current + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip)]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return result.public_bytes(serialization.Encoding.PEM)


def change(root, address):
    ip = ipaddress.IPv4Address(address)
    check(ip.is_loopback or any(ip in ipaddress.ip_network(net) for net in
          ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")), "Use a private IPv4 address.")
    server, client = root / "Server", root / "Client"
    check((server / "backend").read_text() == "lab", "Requires an existing SQLite lab server.")
    sj, cj = server / "join.json", client / "join.json"
    pem, key = server / "server.pem", server / "server.key"
    old, oldpin = profile(sj)
    check(profile(cj) == (old, oldpin), "Server and client are paired with different profiles.")
    check(pem.read_text() == old["certificate"], "Server certificate mismatch.")
    oldkey = client / (oldpin + ".key")
    check(oldkey.is_file() and not oldkey.is_symlink(), "Missing local device enrollment.")
    dev = hashlib.sha256(oldkey.read_text().encode()).hexdigest()
    db_path = server / "lab.sqlite3"
    check(db_path.is_file(), "Database missing.")
    if old["host"] == address:
        return oldpin
    # Check that this address belongs to this PC and reserve the port without listening.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind((address, old["port"]))
        newpem = reissue(x509.load_pem_x509_certificate(pem.read_bytes()), key, ip)
        newpin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(newpem.decode())).hexdigest()
        newkey = client / (newpin + ".key")
        check(not newkey.exists(), "Unexpected enrollment collision.")
        newdata = json.dumps(dict(old, host=address, certificate=newpem.decode())).encode()
        backups = {pem: pem.read_bytes(), sj: sj.read_bytes(), cj: cj.read_bytes()}
        conn = sqlite3.connect(db_path.resolve().as_uri() + "?mode=rw", uri=True, timeout=3)
        changed = False
        try:
            conn.execute("BEGIN EXCLUSIVE")
            check(conn.execute("SELECT pin FROM sw_server_identity").fetchall() == [(oldpin,)],
                  "Existing database identity mismatch.")
            check(conn.execute("SELECT approved FROM sw_devices WHERE id=?", (dev,)).fetchone() == (1,),
                  "This local device is not approved.")
            check(conn.execute("SELECT version FROM sw_team_version").fetchall() == [(1,)],
                  "Unsupported schema.")
            history = server / "AddressHistory" / uuid.uuid4().hex
            history.mkdir(parents=True)
            for file, contents in backups.items():
                (history / (file.parent.name + "-" + file.name)).write_bytes(contents)
            # Retain only public profiles and pins for recovery. No key copies.
            (history / "pins.json").write_text(json.dumps({"old": oldpin, "new": newpin}))
            candidate = history / "candidate.pem"
            candidate.write_bytes(newpem)
            validate_tls(candidate, key, address)
            conn.execute("UPDATE sw_server_identity SET pin=? WHERE pin=?", (newpin, oldpin))
            changed = True
            oldkey.rename(newkey)
            replace(pem, newpem)
            replace(sj, newdata)
            replace(cj, newdata)
            check(profile(sj) == profile(cj) and profile(sj)[1] == newpin, "Profile verification failed.")
            validate_tls(pem, key, address)
            conn.commit()
        except BaseException:
            conn.rollback()
            if changed:
                for file, data in backups.items():
                    replace(file, data)
                if newkey.exists() and not oldkey.exists():
                    newkey.rename(oldkey)
            raise
        finally:
            conn.close()
    return newpin


def main():
    root = Path(os.environ["LOCALAPPDATA"]) / "SecureWorkAI" / "Team"
    current, _ = profile(root / "Server" / "join.json")
    print("Current Team server address", current["host"])
    if len(sys.argv) == 3:
        check(sys.argv[1] == current["host"], "Unexpected old address.")
        target = sys.argv[2]
    else:
        target = input("Stop Team server, close the client and enter the new private IPv4 address ").strip()
    pin = change(root, target)
    print("Team address", target, "port", current["port"])
    print("Public certificate SHA-256", pin)
    print("Use Start Team server.cmd and reopen the client. Share only", root / "Server" / "join.json")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("Address change failed.", type(exc).__name__, str(exc) if isinstance(exc, ValueError) else "")
        sys.exit(1)
