import os

import pytest

from team.store import Store


def test_schema(tmp_path):
    db = Store(os.environ.get("SW_TEST_EMPTY_PG") or tmp_path / "lab.db")
    db.initialize()
    db.initialize()
    with pytest.raises(Exception):
        with db.tx() as t:
            t.run("INSERT INTO sw_roles VALUES(?)", "rollback_role")
            t.run(
                "INSERT INTO sw_people(name,password_hash,role) VALUES(?,?,?)",
                "x",
                "invalid",
                "no_such_role",
            )
    with db.tx() as t:
        assert t.one("SELECT * FROM sw_roles WHERE name=?", "rollback_role") is None
        assert t.one("SELECT version FROM sw_team_version")["version"] == 1
        assert t.one("SELECT name FROM sw_roles WHERE name='employee'")

    from fastapi.testclient import TestClient

    from team.api import create_app

    assert TestClient(create_app(db)).get("/health").json() == {"ready": True}
