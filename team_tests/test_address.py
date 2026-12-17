import secrets
import socket
import threading
import time
from unittest.mock import patch

import pytest

from scripts.change_team_ipv4 import change, profile
from team.client import Client
from team.server import setup, server


def test_change(tmp_path):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    pw = secrets.token_hex(20)
    public = setup(tmp_path, "127.0.0.1", port, "admin", pw)
    old = Client(tmp_path / "Client")
    with pytest.raises(ValueError):
        change(tmp_path, "8.8.8.8")
    # Force a profile write error after certificate and database changes.
    from scripts.change_team_ipv4 import replace
    def fault(path, data):
        if path == public and b"127.0.0.2" in data:
            raise OSError("simulated failure")
        return replace(path, data)
    with patch("scripts.change_team_ipv4.replace", fault), pytest.raises(OSError):
        change(tmp_path, "127.0.0.2")
    assert Client(tmp_path / "Client").device_id == old.device_id
    assert server(tmp_path).config.host == "127.0.0.1"
    pin = change(tmp_path, "127.0.0.2")
    assert pin == profile(public)[1] != old.pin
    assert change(tmp_path, "127.0.0.2") == pin
    client = Client(tmp_path / "Client")
    assert client.host == "127.0.0.2" and client.device_id == old.device_id
    service = server(tmp_path)
    thread = threading.Thread(target=service.run, daemon=True)
    thread.start()
    try:
        for _ in range(100):
            if service.started:
                break
            time.sleep(.05)
        assert service.started
        client.request("login", user="admin", password=pw)
        assert client.request("state")["role"] == "administrator"
    finally:
        service.should_exit = True
        thread.join(10)
