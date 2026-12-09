"""SQLite storage for the hub (one file per profile: <data>/profiles/<profile>/hub.db).

The hub stores only what OpenCTI does not: case bindings, published asset-map snapshots, the hosts analysts
added to a map by hand, confirmed host -> System aliases, pinned layouts, a short-lived cache, and the audit log.
OpenCTI tokens are never written here.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

SNAPSHOTS_KEPT = 5

MIGRATIONS: list[str] = [
    # 1: the v1 schema
    """
    CREATE TABLE case_binding(
        pm_case_id TEXT PRIMARY KEY,
        octi_case_id TEXT NOT NULL,
        octi_case_name TEXT,
        customer TEXT NOT NULL,
        bound_by TEXT NOT NULL,
        bound_at TEXT NOT NULL);
    CREATE TABLE snapshot(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        pm_case_id TEXT NOT NULL,
        published_at TEXT NOT NULL,
        published_by TEXT NOT NULL,
        assetmap_json TEXT NOT NULL);
    CREATE INDEX snapshot_case ON snapshot(pm_case_id, id);
    CREATE TABLE alias(
        pm_case_id TEXT NOT NULL,
        node_id TEXT NOT NULL,
        octi_id TEXT NOT NULL,
        method TEXT NOT NULL,
        confirmed_by TEXT,
        confirmed_at TEXT NOT NULL,
        PRIMARY KEY(pm_case_id, node_id));
    CREATE TABLE layout(
        pm_case_id TEXT NOT NULL,
        view TEXT NOT NULL,
        positions_json TEXT NOT NULL,
        updated_by TEXT,
        updated_at TEXT NOT NULL,
        PRIMARY KEY(pm_case_id, view));
    CREATE TABLE octi_cache(
        key TEXT PRIMARY KEY,
        value_json TEXT NOT NULL,
        expires_at REAL NOT NULL);
    CREATE TABLE audit(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL,
        user TEXT NOT NULL,
        action TEXT NOT NULL,
        target TEXT,
        detail_json TEXT);
    CREATE INDEX audit_target ON audit(target);
    CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
    CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
    """,
    # 2 (v2): hosts and external addresses analysts add by hand, layered over whichever snapshot is the latest
    """
    CREATE TABLE manual_node(
        pm_case_id TEXT NOT NULL,
        node_id TEXT NOT NULL,
        node_json TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_by TEXT,
        updated_at TEXT,
        PRIMARY KEY(pm_case_id, node_id));
    """,
]


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class Store:
    def __init__(self, path: str | Path):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        if self.path != ":memory:":
            self.db.execute("PRAGMA journal_mode=WAL")
        self.migrate()
        self.cache_sweep()

    # ------------------------------------------------------------ plumbing
    def migrate(self) -> int:
        with self._lock:
            v = self.db.execute("PRAGMA user_version").fetchone()[0]
            for i, sql in enumerate(MIGRATIONS[v:], start=v + 1):
                self.db.executescript("BEGIN;" + sql + f"PRAGMA user_version={i};COMMIT;")
            return self.db.execute("PRAGMA user_version").fetchone()[0]

    def _q(self, sql: str, args: Iterable[Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self.db.execute(sql, tuple(args)).fetchall()

    def _x(self, sql: str, args: Iterable[Any] = ()) -> int:
        with self._lock:
            cur = self.db.execute(sql, tuple(args))
            return cur.rowcount

    def close(self) -> None:
        with self._lock:
            self.db.close()

    # ------------------------------------------------------------ bindings
    def get_binding(self, pm_case_id: str) -> dict | None:
        r = self._q("SELECT * FROM case_binding WHERE pm_case_id=?", [pm_case_id])
        return dict(r[0]) if r else None

    def set_binding(self, pm_case_id: str, octi_case_id: str, octi_case_name: str, customer: str, user: str) -> dict:
        self._x("""INSERT INTO case_binding(pm_case_id, octi_case_id, octi_case_name, customer, bound_by, bound_at)
                   VALUES(?,?,?,?,?,?) ON CONFLICT(pm_case_id) DO UPDATE SET octi_case_id=excluded.octi_case_id,
                   octi_case_name=excluded.octi_case_name, customer=excluded.customer, bound_by=excluded.bound_by,
                   bound_at=excluded.bound_at""", [pm_case_id, octi_case_id, octi_case_name, customer, user, now_iso()])
        return self.get_binding(pm_case_id)  # type: ignore[return-value]

    def list_cases(self) -> list[dict]:
        rows = self._q("""
            SELECT c.pm_case_id AS id, b.octi_case_id, b.octi_case_name, b.customer, b.bound_by, b.bound_at,
                   s.published_at, s.published_by, s.assetmap_json
            FROM (SELECT pm_case_id FROM case_binding UNION SELECT pm_case_id FROM snapshot) c
            LEFT JOIN case_binding b ON b.pm_case_id = c.pm_case_id
            LEFT JOIN snapshot s ON s.id = (SELECT MAX(id) FROM snapshot WHERE pm_case_id = c.pm_case_id)""")
        out = []
        for r in rows:
            d = dict(r)
            j = d.pop("assetmap_json")
            name, nodes = None, 0
            if j:
                try:
                    a = json.loads(j)
                    name = (a.get("case") or {}).get("name")
                    nodes = len(a.get("nodes") or [])
                except ValueError:
                    pass
            d["name"], d["nodes"] = name, nodes
            out.append(d)
        return sorted(out, key=lambda d: d.get("published_at") or d.get("bound_at") or "", reverse=True)

    # ------------------------------------------------------------ snapshots
    def add_snapshot(self, pm_case_id: str, assetmap: dict, user: str) -> dict:
        ts = now_iso()
        with self._lock:
            self.db.execute("BEGIN")
            try:
                self.db.execute("INSERT INTO snapshot(pm_case_id, published_at, published_by, assetmap_json) VALUES(?,?,?,?)",
                                [pm_case_id, ts, user, json.dumps(assetmap, separators=(",", ":"))])
                self.db.execute("""DELETE FROM snapshot WHERE pm_case_id=? AND id NOT IN
                                   (SELECT id FROM snapshot WHERE pm_case_id=? ORDER BY id DESC LIMIT ?)""",
                                [pm_case_id, pm_case_id, SNAPSHOTS_KEPT])
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise
        return {"published_at": ts, "published_by": user}

    def latest_snapshot(self, pm_case_id: str) -> dict | None:
        r = self._q("SELECT * FROM snapshot WHERE pm_case_id=? ORDER BY id DESC LIMIT 1", [pm_case_id])
        if not r:
            return None
        d = dict(r[0])
        d["assetmap"] = json.loads(d.pop("assetmap_json"))
        return d

    def snapshot_meta(self, pm_case_id: str) -> dict | None:
        """When and by whom the latest map was published, without loading the map itself."""
        r = self._q("SELECT published_at, published_by FROM snapshot WHERE pm_case_id=? ORDER BY id DESC LIMIT 1", [pm_case_id])
        return dict(r[0]) if r else None

    def snapshot_count(self, pm_case_id: str) -> int:
        return self._q("SELECT COUNT(*) FROM snapshot WHERE pm_case_id=?", [pm_case_id])[0][0]

    # ------------------------------------------------------------ manual nodes (kept across publishes)
    def manual_nodes(self, pm_case_id: str) -> list[dict]:
        return [json.loads(r["node_json"]) for r in
                self._q("SELECT node_json FROM manual_node WHERE pm_case_id=? ORDER BY created_at, node_id", [pm_case_id])]

    def get_manual(self, pm_case_id: str, node_id: str) -> dict | None:
        r = self._q("SELECT node_json FROM manual_node WHERE pm_case_id=? AND node_id=?", [pm_case_id, node_id])
        return json.loads(r[0]["node_json"]) if r else None

    def put_manual(self, pm_case_id: str, node: dict, user: str) -> None:
        ts = now_iso()
        self._x("""INSERT INTO manual_node(pm_case_id, node_id, node_json, created_by, created_at) VALUES(?,?,?,?,?)
                   ON CONFLICT(pm_case_id, node_id) DO UPDATE SET node_json=excluded.node_json, updated_by=excluded.created_by,
                   updated_at=excluded.created_at""", [pm_case_id, node["id"], json.dumps(node, separators=(",", ":")), user, ts])

    def delete_manual(self, pm_case_id: str, node_id: str) -> int:
        return self._x("DELETE FROM manual_node WHERE pm_case_id=? AND node_id=?", [pm_case_id, node_id])

    # ------------------------------------------------------------ aliases
    def get_alias(self, pm_case_id: str, node_id: str) -> dict | None:
        r = self._q("SELECT * FROM alias WHERE pm_case_id=? AND node_id=?", [pm_case_id, node_id])
        return dict(r[0]) if r else None

    def aliases(self, pm_case_id: str) -> list[dict]:
        return [dict(r) for r in self._q("SELECT * FROM alias WHERE pm_case_id=?", [pm_case_id])]

    def set_alias(self, pm_case_id: str, node_id: str, octi_id: str, method: str, user: str) -> None:
        self._x("""INSERT INTO alias(pm_case_id, node_id, octi_id, method, confirmed_by, confirmed_at) VALUES(?,?,?,?,?,?)
                   ON CONFLICT(pm_case_id, node_id) DO UPDATE SET octi_id=excluded.octi_id, method=excluded.method,
                   confirmed_by=excluded.confirmed_by, confirmed_at=excluded.confirmed_at""",
                [pm_case_id, node_id, octi_id, method, user, now_iso()])

    def delete_alias(self, pm_case_id: str, node_id: str) -> None:
        self._x("DELETE FROM alias WHERE pm_case_id=? AND node_id=?", [pm_case_id, node_id])

    # ------------------------------------------------------------ layouts
    def get_layout(self, pm_case_id: str, view: str) -> dict | None:
        r = self._q("SELECT * FROM layout WHERE pm_case_id=? AND view=?", [pm_case_id, view])
        if not r:
            return None
        d = dict(r[0])
        d["positions"] = json.loads(d.pop("positions_json"))
        return d

    def set_layout(self, pm_case_id: str, view: str, positions: dict, user: str) -> None:
        self._x("""INSERT INTO layout(pm_case_id, view, positions_json, updated_by, updated_at) VALUES(?,?,?,?,?)
                   ON CONFLICT(pm_case_id, view) DO UPDATE SET positions_json=excluded.positions_json,
                   updated_by=excluded.updated_by, updated_at=excluded.updated_at""",
                [pm_case_id, view, json.dumps(positions, separators=(",", ":")), user, now_iso()])

    # ------------------------------------------------------------ cache (short-lived, per user)
    def cache_get(self, key: str) -> Any:
        r = self._q("SELECT value_json, expires_at FROM octi_cache WHERE key=?", [key])
        if not r or r[0]["expires_at"] < time.time():
            return None
        return json.loads(r[0]["value_json"])

    def cache_set(self, key: str, value: Any, ttl: float = 60.0) -> None:
        self._x("INSERT OR REPLACE INTO octi_cache(key, value_json, expires_at) VALUES(?,?,?)",
                [key, json.dumps(value, separators=(",", ":")), time.time() + ttl])

    def cache_drop_prefix(self, prefix: str) -> int:
        esc = prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        return self._x("DELETE FROM octi_cache WHERE key LIKE ? ESCAPE '\\'", [esc + "%"])

    def cache_sweep(self) -> int:
        return self._x("DELETE FROM octi_cache WHERE expires_at < ?", [time.time()])

    # ------------------------------------------------------------ audit (append-only; triggers refuse UPDATE/DELETE)
    def audit(self, user: str, action: str, target: str | None, detail: dict | None = None) -> None:
        self._x("INSERT INTO audit(ts, user, action, target, detail_json) VALUES(?,?,?,?,?)",
                [now_iso(), user, action, target, json.dumps(detail or {}, separators=(",", ":"), default=str)])

    def audit_rows(self, target_prefix: str | None = None, limit: int = 1000) -> list[dict]:
        if target_prefix:
            rows = self._q("SELECT * FROM audit WHERE target LIKE ? ORDER BY id DESC LIMIT ?", [target_prefix + "%", limit])
        else:
            rows = self._q("SELECT * FROM audit ORDER BY id DESC LIMIT ?", [limit])
        out = []
        for r in rows:
            d = dict(r)
            d["detail"] = json.loads(d.pop("detail_json") or "{}")
            out.append(d)
        return out

    # ------------------------------------------------------------ purge
    def purge_case(self, pm_case_id: str) -> dict:
        """Delete a case's snapshots, manual nodes, layouts, aliases and cache. Binding and audit stay (engagement record)."""
        with self._lock:
            n = {
                "snapshots": self.db.execute("DELETE FROM snapshot WHERE pm_case_id=?", [pm_case_id]).rowcount,
                "layouts": self.db.execute("DELETE FROM layout WHERE pm_case_id=?", [pm_case_id]).rowcount,
                "aliases": self.db.execute("DELETE FROM alias WHERE pm_case_id=?", [pm_case_id]).rowcount,
                "manual nodes": self.db.execute("DELETE FROM manual_node WHERE pm_case_id=?", [pm_case_id]).rowcount,
            }
        n["cache"] = self.cache_drop_prefix(f"{pm_case_id}|")
        return n
