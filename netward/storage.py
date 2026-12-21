"""
Net Ward — Storage Layer (sqlite3 backend for the standalone build)

Single-file sqlite database, stdlib-only. Thread-safe via internal lock
(sqlite3 connections are not thread-safe by default). Sync API; async
callers bridge with `asyncio.to_thread(...)`.

Public contract:
    sources_lookup(ip: str) -> Optional[Source]
    sources_upsert(source: Source) -> None
    patterns_active() -> list[Pattern]
    patterns_upsert(pattern: Pattern) -> None
    patterns_purge_expired(now: float) -> int
    probes_log(probe: Probe) -> None
    probes_purge(now: float | None = None, *, retention_secs=None, max_rows=None) -> int
    probes_recent_for_source(source_id: str, window_secs: int, now: float) -> int
    mirror_response_lookup(response_id: str) -> Optional[MirrorResponse]
    mirror_response_upsert(response: MirrorResponse) -> None
    mesh_intel_archive(intel: MeshIntel) -> None
    alerts_recent(now: float, window_secs: int) -> list[OperatorAlert]
    alerts_upsert(alert: OperatorAlert) -> None

Schema migrations: each migration is a (target_version, ddl) pair in
_MIGRATIONS. On init, Storage reads the persisted version from the
_schema_version table and applies any newer migrations in order. v0
ships the entire base schema as migration 0.

Hot-path priorities (per placeholder contract):
- sources_lookup is sub-millisecond — indexed on ip_address
- patterns_active is cacheable — caller refreshes on intel apply, not per-request
- probes_log is fire-and-forget — caller schedules via to_thread; it also
  bumps match_count/last_matched on the matched pattern

Backend choice is sqlite3 (stdlib) in the standalone build. Postgres / redis
adapters remain a later-release concern; preserve this Storage class's
interface and a swap is mechanical.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import threading
import tempfile
import time
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qsl

from .schema import (
    PROBE_MAX_ROWS,
    PROBE_RETENTION_SECS,
    SCHEMA_VERSION,
    MeshIntel,
    MirrorResponse,
    OperatorAlert,
    Pattern,
    Probe,
    RequestMetadata,
    Source,
)

_REDACTED = "[REDACTED]"

_SENSITIVE_HEADER_NAMES = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "cookie2",
    "set-cookie",
    "set-cookie2",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-session-token",
    "api-key",
    "apikey",
})

_SENSITIVE_FIELD_NAMES = frozenset({
    "password",
    "passwd",
    "pass",
    "pwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "authorization",
    "auth",
    "client_secret",
    "session_id",
    "csrf",
    "csrf_token",
})

_UNSTRUCTURED_SECRET_RE = re.compile(
    r"(?P<key>password|passwd|pass|pwd|secret|token|api[_-]?key|"
    r"access[_-]?token|refresh[_-]?token|authorization|client[_-]?secret)"
    r"(?P<sep>\s*[=:]\s*)"
    r"(?P<quote>[\"']?)"
    r"(?P<value>[^&\"'\s]+)"
    r"(?P=quote)",
    re.IGNORECASE,
)


_BASE_SCHEMA = """
CREATE TABLE IF NOT EXISTS _schema_version (
    version INTEGER PRIMARY KEY,
    applied_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS sources (
    id TEXT PRIMARY KEY,
    ip_address TEXT NOT NULL UNIQUE,
    asn INTEGER,
    asn_name TEXT,
    geo_country TEXT,
    geo_region TEXT,
    reputation TEXT NOT NULL,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    probe_count INTEGER NOT NULL DEFAULT 0,
    legit_count INTEGER NOT NULL DEFAULT 0,
    notes_json TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_sources_ip ON sources(ip_address);
CREATE INDEX IF NOT EXISTS idx_sources_reputation ON sources(reputation);

CREATE TABLE IF NOT EXISTS patterns (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    signature TEXT NOT NULL,
    description TEXT,
    severity TEXT NOT NULL,
    origin TEXT NOT NULL,
    origin_node_id TEXT,
    created_at REAL NOT NULL,
    last_matched REAL,
    match_count INTEGER NOT NULL DEFAULT 0,
    mirror_response_id TEXT,
    confidence REAL NOT NULL DEFAULT 0.5,
    parent_pattern_id TEXT,
    mutation_generation INTEGER NOT NULL DEFAULT 0,
    expires_at REAL
);
CREATE INDEX IF NOT EXISTS idx_patterns_kind ON patterns(kind);
CREATE INDEX IF NOT EXISTS idx_patterns_origin ON patterns(origin);
CREATE INDEX IF NOT EXISTS idx_patterns_expires ON patterns(expires_at);

CREATE TABLE IF NOT EXISTS probes (
    id TEXT PRIMARY KEY,
    timestamp REAL NOT NULL,
    source_id TEXT NOT NULL,
    pattern_id TEXT,
    classification TEXT NOT NULL,
    request_json TEXT NOT NULL,
    response_id TEXT,
    mirror_fired INTEGER NOT NULL DEFAULT 0,
    upstream_passed INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_probes_timestamp ON probes(timestamp);
CREATE INDEX IF NOT EXISTS idx_probes_source ON probes(source_id);
CREATE INDEX IF NOT EXISTS idx_probes_pattern ON probes(pattern_id);

CREATE TABLE IF NOT EXISTS mirror_responses (
    id TEXT PRIMARY KEY,
    matches_pattern_id TEXT NOT NULL,
    intensity TEXT NOT NULL,
    http_status INTEGER NOT NULL,
    headers_json TEXT NOT NULL DEFAULT '{}',
    body_template TEXT NOT NULL,
    body_template_vars_json TEXT NOT NULL DEFAULT '{}',
    description TEXT,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mirror_pattern ON mirror_responses(matches_pattern_id);

CREATE TABLE IF NOT EXISTS mesh_intel (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    origin_node_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    signature TEXT NOT NULL,
    published_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    propagation_count INTEGER NOT NULL DEFAULT 0,
    received_at REAL,
    verified INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_mesh_intel_kind ON mesh_intel(kind);
CREATE INDEX IF NOT EXISTS idx_mesh_intel_expires ON mesh_intel(expires_at);

CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    severity TEXT NOT NULL,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT,
    source_id TEXT,
    pattern_id TEXT,
    triggered_at REAL NOT NULL,
    delivered_to_json TEXT NOT NULL DEFAULT '[]',
    acknowledged INTEGER NOT NULL DEFAULT 0,
    acknowledged_at REAL
);
CREATE INDEX IF NOT EXISTS idx_alerts_triggered ON alerts(triggered_at);
CREATE INDEX IF NOT EXISTS idx_alerts_kind_source ON alerts(kind, source_id);
"""


_MIGRATIONS: list[tuple[int, str]] = [
    (0, _BASE_SCHEMA),
    (1, "ALTER TABLE patterns ADD COLUMN header_name TEXT;"),
    (2, "ALTER TABLE alerts ADD COLUMN count INTEGER NOT NULL DEFAULT 1;"),
]


class StorageError(Exception):
    """Raised on storage layer errors that callers should surface."""


def listener_mode(conn: sqlite3.Connection) -> Optional[str]:
    """Legacy and management-only databases have no listener identity."""
    if not conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='_listener_mode'"
    ).fetchone():
        return None
    rows = conn.execute("SELECT mode FROM _listener_mode LIMIT 2").fetchall()
    if len(rows) != 1 or rows[0][0] not in ("proxy", "honeypot"):
        return "unknown"
    return rows[0][0]


class UnavailableStorage:
    """Explicit no-persistence mode; the capture layer owns in-memory defaults."""

    def _unavailable(self, *args, **kwargs):
        raise StorageError("persistent storage unavailable")

    sources_lookup = sources_upsert = patterns_active = _unavailable
    patterns_upsert = mirror_response_upsert = mirror_response_lookup = _unavailable
    install_vendor_bundle = _unavailable
    probes_log = alerts_record = alerts_pending = alerts_mark_delivered = _unavailable

    def close(self):
        pass


class Storage:
    """Sqlite-backed Net Ward storage. Open once per process."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        probe_retention_secs: float = PROBE_RETENTION_SECS,
        probe_max_rows: int = PROBE_MAX_ROWS,
    ):
        self.db_path = str(db_path)
        self.probe_retention_secs = float(probe_retention_secs)
        self.probe_max_rows = int(probe_max_rows)
        self._lock = threading.Lock()
        self._readonly = False
        # Create privately from the first byte. SQLite derives the WAL and
        # shared-memory permissions from this file. Never chmod existing paths.
        if os.name == "posix" and self.db_path not in ("", ":memory:"):
            try:
                fd = os.open(self.db_path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
            except FileExistsError:
                if Path(self.db_path).is_symlink() and not Path(self.db_path).exists():
                    raise StorageError("database symlink has no target")
            else:
                os.close(fd)
        self._conn = sqlite3.connect(
            self.db_path,
            check_same_thread=False,
            isolation_level=None,
        )
        try:
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._migrate()
        except Exception:
            self._conn.close()
            raise

    @classmethod
    def open_readonly(cls, db_path: str | Path):
        """Preserve operator policy without migrating or writing the source.

        Prefer SQLite's normal locking/WAL reader. A checkpointed WAL database
        may need writable sidecars even for a read-only open. Only in that case,
        read a checked private snapshot; never mark the live file immutable.
        """
        obj = cls.__new__(cls)
        obj._readonly = True
        obj.db_path = str(db_path)
        obj.probe_retention_secs = float(PROBE_RETENTION_SECS)
        obj.probe_max_rows = int(PROBE_MAX_ROWS)
        obj._lock = threading.Lock()
        obj._snapshot_dir = None
        path = Path(db_path).resolve()
        try:
            obj._conn = cls._readonly_connection(path)
        except sqlite3.Error:
            obj._snapshot_dir = tempfile.TemporaryDirectory(prefix="netward-readonly-")
            try:
                snapshot = Path(obj._snapshot_dir.name) / "snapshot.db"
                cls._copy_checkpointed_database(path, snapshot)
                obj._conn = cls._readonly_connection(snapshot, immutable=True)
                try:
                    if obj._conn.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                        raise StorageError("invalid read-only snapshot")
                except Exception:
                    obj._conn.close()
                    raise
            except Exception:
                obj._snapshot_dir.cleanup()
                raise
        try:
            obj._conn.row_factory = sqlite3.Row
            if obj._conn.execute("SELECT 1 FROM patterns LIMIT 1").fetchone() is None:
                raise StorageError("no stored patterns available")
        except Exception:
            obj.close()
            raise
        return obj

    def bind_listener(self, mode: str) -> Optional[str]:
        """Record the first listener's mode once, before storing any events."""
        with self._lock:
            current = listener_mode(self._conn)
            if current is not None or self._readonly:
                return current
            try:
                # Publish the marker atomically, even if two listeners start
                # together. The first writer wins and cannot be overwritten.
                with self._conn:
                    self._conn.execute("BEGIN IMMEDIATE")
                    if listener_mode(self._conn) is None:
                        self._conn.execute(
                            "CREATE TABLE _listener_mode ("
                            "id INTEGER PRIMARY KEY CHECK(id=1), "
                            "mode TEXT NOT NULL CHECK(mode IN ('proxy','honeypot')))"
                        )
                        self._conn.execute("INSERT INTO _listener_mode VALUES (1, ?)", (mode,))
            except sqlite3.OperationalError:
                # Opening a read-only WAL can succeed until the first write.
                # Retain saved rules without appending unmarked events.
                self._conn.execute("PRAGMA query_only=ON")
                self._readonly = True
            return listener_mode(self._conn)

    @staticmethod
    def _readonly_connection(path: Path, *, immutable: bool = False):
        uri = path.as_uri() + "?mode=ro" + ("&immutable=1" if immutable else "")
        conn = sqlite3.connect(uri, uri=True, check_same_thread=False, isolation_level=None)
        try:
            # Opening alone is lazy: exercise the read before accepting it.
            conn.execute("SELECT 1 FROM patterns LIMIT 1").fetchone()
        except Exception:
            conn.close()
            raise
        return conn

    @staticmethod
    def _copy_checkpointed_database(source: Path, target: Path) -> None:
        def fingerprint():
            # Never discard a WAL (which may contain the latest disables), a
            # rollback journal, or an existing WAL index. Let SQLite read those.
            for suffix in ("-wal", "-shm", "-journal"):
                try:
                    Path(str(source) + suffix).lstat()
                except FileNotFoundError:
                    continue
                raise StorageError("database sidecars prevent snapshot fallback")
            st = source.stat()
            return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)

        before = fingerprint()
        # Private 0700 directory, exclusive 0600 file; no source chmod/checkpoint.
        with source.open("rb") as src, target.open("xb") as dst:
            target.chmod(0o600)
            shutil.copyfileobj(src, dst)
        if fingerprint() != before:
            raise StorageError("database changed during snapshot fallback")

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            finally:
                snapshot_dir = getattr(self, "_snapshot_dir", None)
                if snapshot_dir is not None:
                    snapshot_dir.cleanup()

    def __enter__(self) -> "Storage":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _migrate(self) -> None:
        with self._lock:
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS _schema_version "
                "(version INTEGER PRIMARY KEY, applied_at REAL NOT NULL)"
            )
            row = self._conn.execute(
                "SELECT MAX(version) AS v FROM _schema_version"
            ).fetchone()
            current = row["v"] if row and row["v"] is not None else -1
            # Sort by target version so out-of-order entries in _MIGRATIONS
            # cannot skip or apply migrations in the wrong sequence.
            for target, ddl in sorted(_MIGRATIONS, key=lambda m: m[0]):
                if target > current:
                    self._conn.executescript(ddl)
                    self._conn.execute(
                        "INSERT OR REPLACE INTO _schema_version(version, applied_at) "
                        "VALUES (?, ?)",
                        (target, time.time()),
                    )
                    if target >= SCHEMA_VERSION:
                        break

    # ----- Source -----

    def sources_lookup(self, ip: str) -> Optional[Source]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM sources WHERE ip_address = ?", (ip,)
            ).fetchone()
        return _row_to_source(row) if row else None

    def sources_upsert(self, source: Source) -> None:
        cols, vals = _source_columns(source)
        placeholders = ",".join(["?"] * len(cols))
        update_clause = ",".join(f"{c}=excluded.{c}" for c in cols if c != "id")
        sql = (
            f"INSERT INTO sources({','.join(cols)}) VALUES({placeholders}) "
            f"ON CONFLICT(id) DO UPDATE SET {update_clause}"
        )
        with self._lock:
            self._conn.execute(sql, vals)

    # ----- Pattern -----

    def patterns_active(self) -> list[Pattern]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM patterns "
                "WHERE expires_at IS NULL OR expires_at > strftime('%s','now') "
                "ORDER BY origin, confidence DESC, match_count DESC"
            ).fetchall()
        return [_row_to_pattern(r) for r in rows]

    def patterns_upsert(self, pattern: Pattern) -> None:
        # Regex policy guard runs before commit. Catastrophic-backtracking
        # patterns are rejected here, never reach the live classifier.
        from netward.regex_policy import validate_pattern_signature
        validate_pattern_signature(pattern.get("signature", ""))
        cols, vals = _pattern_columns(pattern)
        placeholders = ",".join(["?"] * len(cols))
        update_clause = ",".join(f"{c}=excluded.{c}" for c in cols if c != "id")
        sql = (
            f"INSERT INTO patterns({','.join(cols)}) VALUES({placeholders}) "
            f"ON CONFLICT(id) DO UPDATE SET {update_clause}"
        )
        with self._lock:
            self._conn.execute(sql, vals)

    def patterns_purge_expired(self, now: float) -> int:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM patterns WHERE origin != 'vendor' "
                "AND expires_at IS NOT NULL AND expires_at <= ?",
                (now,),
            )
            return cur.rowcount

    def install_vendor_bundle(self, patterns, mirrors, *, force=False) -> tuple[int, int]:
        """Atomically refresh vendor definitions without resetting operator state.

        Disabled vendor rows are retained as policy records. Non-vendor patterns,
        and mirrors used by non-vendor patterns, are never overwritten.
        """
        from netward.regex_policy import validate_pattern_signature

        # Validate and serialise the entire pack before the first write.
        pattern_rows = []
        for pattern in patterns:
            validate_pattern_signature(pattern["signature"])
            cols, vals = _pattern_columns(pattern)
            pattern_rows.append(dict(zip(cols, vals)))
        mirror_rows = [dict(zip(*_mirror_response_columns(m))) for m in mirrors]
        pattern_fields = ("kind", "signature", "description", "severity",
                          "mirror_response_id", "confidence", "header_name")

        def refresh(table, incoming, fields, existing):
            if existing is None:
                columns = list(incoming)
                self._conn.execute(
                    f"INSERT INTO {table} ({','.join(columns)}) "
                    f"VALUES ({','.join('?' for _ in columns)})",
                    [incoming[c] for c in columns],
                )
                return 1
            if force or any(existing[c] != incoming[c] for c in fields):
                self._conn.execute(
                    f"UPDATE {table} SET {','.join(c + '=?' for c in fields)} WHERE id=?",
                    [incoming[c] for c in fields] + [incoming["id"]],
                )
                return 1
            return 0

        with self._lock:
            self._conn.execute("SAVEPOINT vendor_refresh")
            try:
                owned = set()
                protected = set()
                for row in self._conn.execute("SELECT origin, mirror_response_id FROM patterns"):
                    (owned if row["origin"] == "vendor" else protected).add(row["mirror_response_id"])
                mirror_count = 0
                for incoming in mirror_rows:
                    existing = self._conn.execute(
                        "SELECT * FROM mirror_responses WHERE id=?", (incoming["id"],)
                    ).fetchone()
                    if existing is not None and (incoming["id"] in protected or incoming["id"] not in owned):
                        continue
                    fields = [c for c in incoming if c not in ("id", "created_at")]
                    mirror_count += refresh("mirror_responses", incoming, fields, existing)
                pattern_count = 0
                for incoming in pattern_rows:
                    existing = self._conn.execute(
                        "SELECT * FROM patterns WHERE id=?", (incoming["id"],)
                    ).fetchone()
                    if existing is not None and existing["origin"] != "vendor":
                        continue
                    pattern_count += refresh("patterns", incoming, pattern_fields, existing)
                self._conn.execute("RELEASE vendor_refresh")
                return pattern_count, mirror_count
            except BaseException:
                self._conn.execute("ROLLBACK TO vendor_refresh")
                self._conn.execute("RELEASE vendor_refresh")
                raise

    # ----- Probe -----

    def probes_log(self, probe: Probe) -> None:
        cols, vals = _probe_columns(probe)
        placeholders = ",".join(["?"] * len(cols))
        sql = f"INSERT OR REPLACE INTO probes({','.join(cols)}) VALUES({placeholders})"
        pattern_id = probe.get("pattern_id")
        with self._lock:
            self._conn.execute(sql, vals)
            if pattern_id:
                self._conn.execute(
                    "UPDATE patterns SET match_count = match_count + 1, "
                    "last_matched = MAX(COALESCE(last_matched, 0), ?) WHERE id = ?",
                    (float(probe["timestamp"]), pattern_id),
                )
            self._purge_probes_locked(
                now=time.time(),
                retention_secs=self.probe_retention_secs,
                max_rows=self.probe_max_rows,
            )

    def probes_purge(
        self,
        now: float | None = None,
        *,
        retention_secs: float | None = None,
        max_rows: int | None = None,
    ) -> int:
        """Drop probes older than TTL and/or over the max-row cap. Newest kept."""
        with self._lock:
            return self._purge_probes_locked(
                now=time.time() if now is None else float(now),
                retention_secs=(
                    self.probe_retention_secs
                    if retention_secs is None
                    else float(retention_secs)
                ),
                max_rows=self.probe_max_rows if max_rows is None else int(max_rows),
            )

    def _purge_probes_locked(
        self,
        now: float,
        retention_secs: float,
        max_rows: int,
    ) -> int:
        removed = 0
        if retention_secs > 0:
            cur = self._conn.execute(
                "DELETE FROM probes WHERE timestamp < ?",
                (now - retention_secs,),
            )
            removed += int(cur.rowcount or 0)
        if max_rows > 0:
            row = self._conn.execute("SELECT COUNT(*) AS c FROM probes").fetchone()
            extra = int(row["c"] if row else 0) - max_rows
            if extra > 0:
                stale = self._conn.execute(
                    "SELECT id FROM probes ORDER BY timestamp ASC, id ASC LIMIT ?",
                    (extra,),
                ).fetchall()
                ids = [r["id"] for r in stale]
                if ids:
                    cur = self._conn.execute(
                        f"DELETE FROM probes WHERE id IN ({','.join('?' * len(ids))})",
                        ids,
                    )
                    removed += int(cur.rowcount or 0)
        return removed

    def probes_recent_for_source(
        self, source_id: str, window_secs: int, now: float
    ) -> int:
        cutoff = now - window_secs
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS c FROM probes "
                "WHERE source_id = ? AND timestamp >= ?",
                (source_id, cutoff),
            ).fetchone()
        return int(row["c"]) if row else 0

    # ----- MirrorResponse -----

    def mirror_response_lookup(self, response_id: str) -> Optional[MirrorResponse]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM mirror_responses WHERE id = ?", (response_id,)
            ).fetchone()
        return _row_to_mirror_response(row) if row else None

    def mirror_response_upsert(self, response: MirrorResponse) -> None:
        cols, vals = _mirror_response_columns(response)
        placeholders = ",".join(["?"] * len(cols))
        update_clause = ",".join(f"{c}=excluded.{c}" for c in cols if c != "id")
        sql = (
            f"INSERT INTO mirror_responses({','.join(cols)}) VALUES({placeholders}) "
            f"ON CONFLICT(id) DO UPDATE SET {update_clause}"
        )
        with self._lock:
            self._conn.execute(sql, vals)

    # ----- MeshIntel -----

    def mesh_intel_archive(self, intel: MeshIntel) -> None:
        cols, vals = _mesh_intel_columns(intel)
        placeholders = ",".join(["?"] * len(cols))
        sql = (
            f"INSERT OR REPLACE INTO mesh_intel({','.join(cols)}) "
            f"VALUES({placeholders})"
        )
        with self._lock:
            self._conn.execute(sql, vals)

    # ----- OperatorAlert -----

    def alerts_recent(self, now: float, window_secs: int) -> list[OperatorAlert]:
        cutoff = now - window_secs
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM alerts WHERE triggered_at >= ? ORDER BY triggered_at DESC",
                (cutoff,),
            ).fetchall()
        return [_row_to_alert(r) for r in rows]

    def alerts_upsert(self, alert: OperatorAlert) -> None:
        cols, vals = _alert_columns(alert)
        placeholders = ",".join(["?"] * len(cols))
        update_clause = ",".join(f"{c}=excluded.{c}" for c in cols if c != "id")
        sql = (
            f"INSERT INTO alerts({','.join(cols)}) VALUES({placeholders}) "
            f"ON CONFLICT(id) DO UPDATE SET {update_clause}"
        )
        with self._lock:
            self._conn.execute(sql, vals)

    def alerts_record(self, alert: OperatorAlert, window_secs: float) -> tuple[OperatorAlert, bool]:
        """Persist an alert or atomically roll it into a recent matching alert.

        Returns the stored alert and whether it is new (and needs delivery).
        """
        when = float(alert["triggered_at"])
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM alerts WHERE kind = ? AND source_id IS ? "
                "AND pattern_id IS ? AND triggered_at BETWEEN ? AND ? "
                "ORDER BY triggered_at DESC LIMIT 1",
                (
                    alert["kind"], alert.get("source_id"), alert.get("pattern_id"),
                    when - window_secs, when,
                ),
            ).fetchone()
            if row:
                merged = _row_to_alert(row)
                merged["count"] = merged.get("count", 1) + 1
                merged["body"] = alert.get("body", merged.get("body", ""))
                self._conn.execute(
                    "UPDATE alerts SET count = ?, body = ? WHERE id = ?",
                    (merged["count"], merged["body"], merged["id"]),
                )
                return merged, False

            cols, vals = _alert_columns(alert)
            placeholders = ",".join("?" for _ in cols)
            self._conn.execute(
                f"INSERT INTO alerts({','.join(cols)}) VALUES({placeholders})", vals
            )
            return alert, True

    def alerts_mark_delivered(self, alert_id: str, channels: list[str]) -> None:
        """Merge successful channel receipts without overwriting a dedup count."""
        with self._lock:
            row = self._conn.execute(
                "SELECT delivered_to_json FROM alerts WHERE id = ?", (alert_id,)
            ).fetchone()
            if row is None:
                return
            delivered = list(dict.fromkeys(json.loads(row["delivered_to_json"]) + channels))
            self._conn.execute(
                "UPDATE alerts SET delivered_to_json = ? WHERE id = ?",
                (json.dumps(delivered), alert_id),
            )

    def alerts_pending(self, channels: list[str], now: float, max_age_secs: float = 604800) -> list[OperatorAlert]:
        """Recent alerts still missing a receipt for a configured destination."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM alerts WHERE triggered_at >= ? ORDER BY triggered_at",
                (now - max_age_secs,),
            ).fetchall()
        return [alert for row in rows if
                set(channels) - set((alert := _row_to_alert(row))["delivered_to"])][:100]


# =============================================================================
# Row <-> TypedDict adapters
# =============================================================================

def _source_columns(s: Source) -> tuple[list[str], list[Any]]:
    return (
        [
            "id", "ip_address", "asn", "asn_name", "geo_country", "geo_region",
            "reputation", "first_seen", "last_seen", "probe_count", "legit_count",
            "notes_json",
        ],
        [
            s["id"], s["ip_address"], s.get("asn"), s.get("asn_name"),
            s.get("geo_country"), s.get("geo_region"), s["reputation"],
            s["first_seen"], s["last_seen"],
            int(s.get("probe_count", 0)), int(s.get("legit_count", 0)),
            json.dumps(s.get("notes", [])),
        ],
    )


def _row_to_source(row: sqlite3.Row) -> Source:
    out: Source = {
        "id": row["id"],
        "ip_address": row["ip_address"],
        "asn": row["asn"],
        "asn_name": row["asn_name"],
        "geo_country": row["geo_country"],
        "geo_region": row["geo_region"],
        "reputation": row["reputation"],
        "first_seen": row["first_seen"],
        "last_seen": row["last_seen"],
        "probe_count": int(row["probe_count"]),
        "legit_count": int(row["legit_count"]),
        "notes": json.loads(row["notes_json"]),
    }
    return out


def _pattern_columns(p: Pattern) -> tuple[list[str], list[Any]]:
    return (
        [
            "id", "kind", "signature", "description", "severity", "origin",
            "origin_node_id", "created_at", "last_matched", "match_count",
            "mirror_response_id", "confidence", "parent_pattern_id",
            "mutation_generation", "expires_at", "header_name",
        ],
        [
            p["id"], p["kind"], p["signature"], p.get("description"),
            p["severity"], p["origin"], p.get("origin_node_id"),
            p["created_at"], p.get("last_matched"),
            int(p.get("match_count", 0)), p.get("mirror_response_id"),
            float(p.get("confidence", 0.5)), p.get("parent_pattern_id"),
            int(p.get("mutation_generation", 0)),
            p.get("expires_at"), p.get("header_name"),
        ],
    )


def _row_to_pattern(row: sqlite3.Row) -> Pattern:
    out: Pattern = {
        "id": row["id"],
        "kind": row["kind"],
        "signature": row["signature"],
        "description": row["description"] or "",
        "severity": row["severity"],
        "origin": row["origin"],
        "origin_node_id": row["origin_node_id"],
        "created_at": row["created_at"],
        "last_matched": row["last_matched"],
        "match_count": int(row["match_count"]),
        "mirror_response_id": row["mirror_response_id"],
        "confidence": float(row["confidence"]),
        "parent_pattern_id": row["parent_pattern_id"],
        "mutation_generation": int(row["mutation_generation"]),
        "expires_at": row["expires_at"],
        "header_name": row["header_name"] if "header_name" in row.keys() else None,
    }
    return out


def _probe_columns(pr: Probe) -> tuple[list[str], list[Any]]:
    request: RequestMetadata = pr.get("request", {})  # type: ignore[assignment]
    return (
        [
            "id", "timestamp", "source_id", "pattern_id", "classification",
            "request_json", "response_id", "mirror_fired", "upstream_passed",
        ],
        [
            pr["id"], pr["timestamp"], pr["source_id"], pr.get("pattern_id"),
            pr["classification"], json.dumps(redact_request_metadata(request)),
            pr.get("response_id"),
            1 if pr.get("mirror_fired") else 0,
            1 if pr.get("upstream_passed") else 0,
        ],
    )


def redact_request_metadata(request: RequestMetadata | dict) -> dict:
    """Return a persist-safe copy of request metadata. Does not mutate input."""
    if not isinstance(request, dict):
        return {}
    out = dict(request)
    headers = request.get("headers")
    if isinstance(headers, dict):
        out["headers"] = {
            key: (_REDACTED if _is_sensitive_header(str(key)) else value)
            for key, value in headers.items()
        }
    query = request.get("query_string")
    if isinstance(query, str) and query:
        out["query_string"] = _redact_urlencoded(query)
    body = request.get("body_snippet")
    if isinstance(body, str) and body:
        out["body_snippet"] = _redact_body_snippet(body)
    return out


def _is_sensitive_header(name: str) -> bool:
    lowered = name.lower()
    if lowered in _SENSITIVE_HEADER_NAMES:
        return True
    if "authorization" in lowered or "cookie" in lowered:
        return True
    if lowered.endswith("-api-key") or lowered.endswith("-token") or lowered.endswith("-secret"):
        return True
    return False


def _is_sensitive_field(name: str) -> bool:
    return name.lower().replace("-", "_") in _SENSITIVE_FIELD_NAMES


def _redact_urlencoded(raw: str) -> str:
    pairs = parse_qsl(raw, keep_blank_values=True)
    if not pairs and "=" not in raw:
        return raw
    return "&".join(
        f"{key}={_REDACTED if _is_sensitive_field(key) else value}"
        for key, value in pairs
    )


def _redact_json_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: (
                _REDACTED if _is_sensitive_field(str(key)) else _redact_json_value(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_json_value(item) for item in value]
    return value


def _redact_body_snippet(body: str) -> str:
    stripped = body.lstrip()
    if stripped[:1] in "{[":
        try:
            return json.dumps(
                _redact_json_value(json.loads(body)),
                separators=(",", ":"),
            )
        except (TypeError, ValueError):
            pass
    if "=" in body:
        redacted = _redact_urlencoded(body)
        if _REDACTED in redacted or redacted != body:
            return redacted
    return _UNSTRUCTURED_SECRET_RE.sub(
        lambda match: f"{match.group('key')}{match.group('sep')}"
        f"{match.group('quote')}{_REDACTED}{match.group('quote')}",
        body,
    )


def _mirror_response_columns(m: MirrorResponse) -> tuple[list[str], list[Any]]:
    return (
        [
            "id", "matches_pattern_id", "intensity", "http_status",
            "headers_json", "body_template", "body_template_vars_json",
            "description", "created_at",
        ],
        [
            m["id"], m["matches_pattern_id"], m["intensity"],
            int(m["http_status"]),
            json.dumps(m.get("headers", {})),
            m["body_template"],
            json.dumps(m.get("body_template_vars", {})),
            m.get("description"), m["created_at"],
        ],
    )


def _row_to_mirror_response(row: sqlite3.Row) -> MirrorResponse:
    out: MirrorResponse = {
        "id": row["id"],
        "matches_pattern_id": row["matches_pattern_id"],
        "intensity": row["intensity"],
        "http_status": int(row["http_status"]),
        "headers": json.loads(row["headers_json"]),
        "body_template": row["body_template"],
        "body_template_vars": json.loads(row["body_template_vars_json"]),
        "description": row["description"] or "",
        "created_at": row["created_at"],
    }
    return out


def _mesh_intel_columns(mi: MeshIntel) -> tuple[list[str], list[Any]]:
    return (
        [
            "id", "kind", "origin_node_id", "payload_json", "signature",
            "published_at", "expires_at", "propagation_count", "received_at",
            "verified",
        ],
        [
            mi["id"], mi["kind"], mi["origin_node_id"],
            json.dumps(mi.get("payload", {})), mi["signature"],
            mi["published_at"], mi["expires_at"],
            int(mi.get("propagation_count", 0)),
            mi.get("received_at"),
            1 if mi.get("verified") else 0,
        ],
    )


def _alert_columns(a: OperatorAlert) -> tuple[list[str], list[Any]]:
    return (
        [
            "id", "severity", "kind", "title", "body", "source_id",
            "pattern_id", "triggered_at", "delivered_to_json",
            "acknowledged", "acknowledged_at", "count",
        ],
        [
            a["id"], a["severity"], a["kind"], a["title"], a.get("body"),
            a.get("source_id"), a.get("pattern_id"), a["triggered_at"],
            json.dumps(a.get("delivered_to", [])),
            1 if a.get("acknowledged") else 0,
            a.get("acknowledged_at"), int(a.get("count", 1)),
        ],
    )


def _row_to_alert(row: sqlite3.Row) -> OperatorAlert:
    out: OperatorAlert = {
        "id": row["id"],
        "severity": row["severity"],
        "kind": row["kind"],
        "title": row["title"],
        "body": row["body"] or "",
        "source_id": row["source_id"],
        "pattern_id": row["pattern_id"],
        "triggered_at": row["triggered_at"],
        "delivered_to": json.loads(row["delivered_to_json"]),
        "acknowledged": bool(row["acknowledged"]),
        "acknowledged_at": row["acknowledged_at"],
        "count": int(row["count"]),
    }
    return out
