from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import json
import os
import sqlite3
from pathlib import Path

from .policy import PolicyError, validate_config


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def dump(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


class Store:
    def __init__(self, root):
        self.root = Path(root).resolve()
        if not (self.root / "project.json").is_file():
            raise PolicyError("Initialize a project first")
        self.config = validate_config(json.loads((self.root / "project.json").read_text(encoding="utf-8")))
        self.db = sqlite3.connect(self.root / "evidence.sqlite", timeout=30, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS traffic (
          id TEXT PRIMARY KEY, source TEXT NOT NULL, ordinal INTEGER NOT NULL, url TEXT NOT NULL,
          method TEXT NOT NULL, status INTEGER NOT NULL, identity_ref TEXT NOT NULL,
          metadata TEXT NOT NULL, request BLOB NOT NULL, response BLOB NOT NULL, search_text TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS objects (
          kind TEXT NOT NULL, id TEXT NOT NULL, data TEXT NOT NULL, updated TEXT NOT NULL,
          PRIMARY KEY(kind,id));
        CREATE TABLE IF NOT EXISTS attempts (
          id INTEGER PRIMARY KEY, hypothesis TEXT NOT NULL, endpoint TEXT NOT NULL,
          plan_id TEXT NOT NULL UNIQUE, started REAL NOT NULL, completed INTEGER NOT NULL DEFAULT 0,
          bad INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS audit (
          id INTEGER PRIMARY KEY, at TEXT NOT NULL, event TEXT NOT NULL, data TEXT NOT NULL);
        """)
        for path in [self.root / "evidence.sqlite", self.root / "project.json"]:
            os.chmod(path, 0o600)

    def close(self):
        self.db.close()

    @contextlib.contextmanager
    def transaction(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def audit(self, event, data):
        self.db.execute("INSERT INTO audit(at,event,data) VALUES(?,?,?)", (now(), event, dump(data)))

    def put(self, kind, ident, data):
        self.db.execute("INSERT INTO objects VALUES(?,?,?,?) ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data,updated=excluded.updated",
                        (kind, ident, dump(data), now()))

    def get(self, kind, ident):
        row = self.db.execute("SELECT data FROM objects WHERE kind=? AND id=?", (kind, ident)).fetchone()
        if not row:
            raise PolicyError(f"Unknown {kind}: {ident}")
        return json.loads(row[0])

    def all(self, kind):
        return [json.loads(r[0]) for r in self.db.execute("SELECT data FROM objects WHERE kind=? ORDER BY id", (kind,))]

    def traffic(self, ident):
        row = self.db.execute("SELECT * FROM traffic WHERE id=?", (ident,)).fetchone()
        if not row:
            raise PolicyError("Unknown traffic evidence")
        return dict(row)


def initialize(root, config):
    config = validate_config(config)
    path = Path(root).resolve()
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = path / "project.json"
    # Exclusive create: never overwrite existing evidence or runtime settings.
    with target.open("x", encoding="utf-8") as f:
        f.write(dump(config) + "\n")
    os.chmod(target, 0o600)
    store = Store(path)
    store.audit("project_initialized", {"proxy": config["proxy"]})
    store.close()
    return {"project": str(path), "proxy": config["proxy"], "active_rules": len(config.get("read_rules", []))}
