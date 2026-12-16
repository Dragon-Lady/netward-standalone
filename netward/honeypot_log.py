"""Bounded local telemetry for the standalone listener."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import stat
import time
import uuid
from pathlib import Path

from netward import classify, operator_layer
from netward.schema import ALERT_DEDUP_WINDOW_SECS

_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_LOG = logging.getLogger(__name__)


def clean(value: str, limit: int) -> str:
    return "".join(c for c in _ANSI.sub("", value) if c.isprintable())[:limit]


def _open(path: Path) -> int:
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise OSError("expected a private regular file")
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        return fd
    except BaseException:
        os.close(fd)
        raise


def append_line(path: Path, cap: int, record: dict) -> None:
    line = (json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
    if len(line) > cap:
        raise OSError("record exceeds log size limit")
    with os.fdopen(_open(path), "ab") as stream:
        if os.fstat(stream.fileno()).st_size + len(line) <= cap:
            stream.write(line)
            return
    files = [path, *(Path(f"{path}.{i}") for i in range(1, 4))]
    for i in (2, 1, 0):
        if files[i].exists():
            os.close(_open(files[i]))
            files[i].replace(files[i + 1])
    with os.fdopen(_open(path), "ab") as stream:
        stream.write(line)


def source_id(ip: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "netward-source:" + ip))


class LocalEvents:
    """One ordered writer. Never queue a request object or an untrimmed probe."""

    def __init__(self, config, storage):
        self.storage = storage
        self.path = Path(config["honeypot_log_path"])
        self.cap = config["honeypot_log_max_bytes"]
        self.queue = asyncio.Queue(maxsize=512)
        self.dropped = 0
        self.failed = 0
        self.last_warning = {}
        self.writer = asyncio.create_task(self._run())

    def _warn(self, kind):
        now = time.monotonic()
        if now - self.last_warning.get(kind, -60) >= 60:
            self.last_warning[kind] = now
            _LOG.warning("Honeypot %s unavailable, some events may be lost", kind)

    def submit(self, record, probe, severity, flood):
        record["dropped_logs_since_last"] = self.dropped
        try:
            self.queue.put_nowait((record, probe, severity, flood))
            self.dropped = 0
        except asyncio.QueueFull:
            self.dropped += 1

    async def _run(self):
        while (item := await self.queue.get()) is not None:
            await asyncio.to_thread(self._write, *item)

    async def close(self):
        await self.queue.put(None)
        await self.writer
        if self.dropped:
            self._warn("queue")

    def _write(self, record, probe, severity, flood):
        record["dropped_logs_since_last"] += self.failed
        try:
            append_line(self.path, self.cap, record)
            self.failed = 0
        except Exception:
            self.failed = record["dropped_logs_since_last"] + 1
            self._warn("log")

        ip = record["source_ip"]
        if probe:
            try:
                source = self.storage.sources_lookup(ip) or {
                    "id": source_id(ip), "ip_address": ip, "reputation": "neutral",
                    "first_seen": probe["timestamp"], "probe_count": 0, "legit_count": 0,
                    "notes": [],
                }
                probe["source_id"] = source["id"]
                source["last_seen"] = probe["timestamp"]
                source["probe_count" if probe["pattern_id"] else "legit_count"] += 1
                self.storage.sources_upsert(classify.update_source_reputation(source))
                self.storage.probes_log(probe)
            except Exception:
                self._warn("database")
        if flood or record["pattern_id"]:
            try:
                self._alert(ip, probe, record["pattern_id"], severity, flood)
            except Exception:
                self._warn("alerts")

    def _alert(self, ip, probe, pattern_id, severity, flood):
        label = "flood" if flood else "probe"
        alert = {
            "id": str(uuid.uuid4()), "severity": "critical" if flood else clean(severity, 16),
            "kind": "flood_active" if flood else "pattern_match",
            "title": "Request flood detected" if flood else "Probe pattern matched",
            "body": f"Source {ip}, pattern {pattern_id or 'none'}, classification {label}",
            "source_id": probe["source_id"] if probe else source_id(ip),
            "pattern_id": None if flood else pattern_id,
            "triggered_at": probe["timestamp"] if probe else time.time(),
            "delivered_to": [], "count": 1,
        }
        try:
            stored, is_new = self.storage.alerts_record(alert, ALERT_DEDUP_WINDOW_SECS)
        except Exception:
            self._warn("database")
            stored, is_new = None, True
        if is_new:
            receipts = operator_layer.deliver_alert(alert, {}, channels=["stdout"])
            if stored and receipts:
                self.storage.alerts_mark_delivered(stored["id"], receipts)
