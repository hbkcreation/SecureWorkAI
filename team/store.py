"""Small transactions shared between PostgreSQL and a private SQLite lab server."""

import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS sw_team_version (version INTEGER PRIMARY KEY);
CREATE TABLE IF NOT EXISTS sw_roles (name TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS sw_people (
 name TEXT PRIMARY KEY, password_hash TEXT NOT NULL, role TEXT NOT NULL REFERENCES sw_roles(name),
 enabled INTEGER NOT NULL DEFAULT 1, failures INTEGER NOT NULL DEFAULT 0, locked_until BIGINT NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS sw_devices (
 id TEXT PRIMARY KEY, label TEXT NOT NULL, approved INTEGER NOT NULL DEFAULT 0, created BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS sw_sessions (
 id TEXT PRIMARY KEY, person TEXT NOT NULL REFERENCES sw_people(name), device TEXT NOT NULL REFERENCES sw_devices(id),
 access_hash TEXT UNIQUE NOT NULL, refresh_hash TEXT UNIQUE NOT NULL, started BIGINT NOT NULL, seen BIGINT NOT NULL,
 access_end BIGINT NOT NULL, expires BIGINT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS sw_active ON sw_sessions(person,revoked);
CREATE TABLE IF NOT EXISTS sw_grants (
 id TEXT PRIMARY KEY, role TEXT NOT NULL REFERENCES sw_roles(name), label TEXT NOT NULL,
 kind TEXT NOT NULL, target TEXT NOT NULL, UNIQUE(role,kind,target));
CREATE TABLE IF NOT EXISTS sw_history (
 id TEXT PRIMARY KEY, stamp BIGINT NOT NULL, actor TEXT NOT NULL, device TEXT NOT NULL,
 action TEXT NOT NULL, detail TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS sw_history_time ON sw_history(stamp);
CREATE TABLE IF NOT EXISTS sw_alerts (
 id TEXT PRIMARY KEY, stamp BIGINT NOT NULL, person TEXT NOT NULL, device TEXT NOT NULL,
 category TEXT NOT NULL, severity TEXT NOT NULL, detail TEXT NOT NULL, status TEXT NOT NULL, owner TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS sw_alert_time ON sw_alerts(stamp);
CREATE TABLE IF NOT EXISTS sw_metrics (
 session_id TEXT PRIMARY KEY REFERENCES sw_sessions(id), packets BIGINT NOT NULL, flows BIGINT NOT NULL,
 drops BIGINT NOT NULL, updated BIGINT NOT NULL);
"""


def uid():
    return uuid.uuid4().hex


def now():
    return int(time.time())


class Tx:
    def __init__(self, conn, pg):
        self.conn, self.pg = conn, pg

    def run(self, sql, *args):
        return self.conn.execute(sql.replace("?", "%s") if self.pg else sql, args)

    def one(self, sql, *args):
        row = self.run(sql, *args).fetchone()
        return dict(row) if row is not None else None

    def all(self, sql, *args):
        return [dict(r) for r in self.run(sql, *args)]

    def audit(self, actor, action, detail="", device=""):
        self.run(
            "INSERT INTO sw_history VALUES(?,?,?,?,?,?)",
            uid(),
            now(),
            actor,
            device,
            action,
            detail,
        )


class Store:
    def __init__(self, url):
        self.pg = str(url).startswith(("postgresql://", "postgres://"))
        if not self.pg and "://" in str(url):
            raise ValueError("Unsupported database")
        self.url = str(url) if self.pg else str(Path(url).resolve())

    @contextmanager
    def tx(self):
        if self.pg:
            import psycopg
            from psycopg.rows import dict_row

            conn = psycopg.connect(self.url, row_factory=dict_row, connect_timeout=5)
        else:
            conn = sqlite3.connect(self.url, timeout=10)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON")
        try:
            # Serialize policy checks and updates in this small single-server deployment.
            if self.pg:
                conn.execute("SELECT pg_advisory_xact_lock(740068)")
            else:
                conn.execute("BEGIN IMMEDIATE")
            yield Tx(conn, self.pg)
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize(self):
        with self.tx() as t:
            for part in SCHEMA.split(";"):
                if part.strip():
                    t.run(part)
            versions = t.all("SELECT version FROM sw_team_version")
            if not versions:
                t.run("INSERT INTO sw_team_version VALUES(1)")
            elif versions != [{"version": 1}]:
                raise RuntimeError("Unsupported Team schema")
            for name in ("administrator", "employee"):
                t.run("INSERT INTO sw_roles VALUES(?) ON CONFLICT DO NOTHING", name)
