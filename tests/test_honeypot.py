"""Exercise standalone behavior with temporary state and loopback traffic only."""
import asyncio
import json
import os
import socket
import sqlite3
import stat
import subprocess
import sys
from contextlib import asynccontextmanager
from pathlib import Path

import aiohttp
import pytest

from netward import bootstrap, capture, cli, honeypot as hp, mirror, operator_layer as op
from netward import honeypot_log as logs
from netward.report import build_report
from netward.storage import Storage

EXAMPLE = Path(__file__).resolve().parents[1] / "netward/data/example_honeypot_config.json"


@pytest.mark.skipif(os.name != "posix", reason="SIGTERM shutdown")
def test_installed_listener():
    # Run outside the checkout's import path, with the installed console scripts.
    subprocess.run([sys.executable, "-I", Path(__file__).with_name("standalone_smoke.py")],
                   check=True, timeout=35)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_new_database_and_live_sidecars_private(tmp_path):
    db = tmp_path / "private.db"
    old = os.umask(0)
    try:
        with Storage(db):
            for suffix in ("", "-wal", "-shm"):
                assert stat.S_IMODE(Path(str(db) + suffix).stat().st_mode) == 0o600
    finally:
        os.umask(old)
    db.chmod(0o640)
    with Storage(db):
        assert stat.S_IMODE(db.stat().st_mode) == 0o640


@pytest.mark.asyncio
@pytest.mark.parametrize("original", ["honeypot", "proxy"])
async def test_database_cannot_switch_listener_mode(tmp_path, original):
    db = tmp_path / "events.db"
    with Storage(db) as storage:
        assert storage.bind_listener(original) == original
    cfg = config(tmp_path) if original == "proxy" else {
        "node_id": "test", "storage_path": str(db), "upstream_target": "http://127.0.0.1:9",
        "listen_address": "127.0.0.1:0",
    }
    with pytest.raises(op.ValidationError, match="separate database"):
        await asyncio.wait_for(capture.start_capture_loop(cfg), timeout=3)
    with Storage(db) as storage:
        assert storage.bind_listener(original) == original


def config(tmp_path, **changes):
    data = dict(mode="honeypot", node_id="test", storage_path=str(tmp_path / "events.db"))
    return op.resolve_mode(dict(data, **changes))


def records(tmp_path):
    return [json.loads(line) for line in (tmp_path / "netward-honeypot.jsonl").read_text().splitlines()]


def rows(tmp_path, query):
    with sqlite3.connect(tmp_path / "events.db") as conn:
        return conn.execute(query).fetchall()


def test_config(tmp_path):
    path = tmp_path / "config.json"
    data = dict(node_id="test", listen_address="localhost:8080")
    path.write_text(json.dumps(data))
    with pytest.raises(op.ValidationError, match="upstream_target"):
        op.load_config(path)
    assert op.load_config(path, honeypot=True)["mode"] == "honeypot"
    path.write_text(json.dumps(dict(data, upstream_target="http://127.0.0.1:8000")))
    assert "mode" not in op.load_config(path)
    with pytest.raises(op.ValidationError, match="upstream"):
        op.load_config(path, honeypot=True)
    path.write_text(json.dumps(dict(data, mode="proxy")))
    with pytest.raises(op.ValidationError, match="proxy"):
        op.load_config(path, honeypot=True)
    path.write_text(json.dumps(dict(node_id="x", listen_address="0.0.0.0:8080")))
    assert op.load_config(path, honeypot=True, expose=True)["honeypot_expose"]
    assert op.honeypot_address(config(tmp_path)) == ("127.0.0.1", 8080)
    assert op.honeypot_address(config(tmp_path, listen_address="[::1]:9090")) == ("::1", 9090)


@pytest.mark.parametrize("changes", [
    {"mode": "other"}, {"upstream_target": "http://localhost"}, {"mesh_enabled": True},
    {"alert_channels": ["email"]}, {"alert_channels": ["ntfy"]}, {"alert_channels": ["slack"]},
    {"listen_address": "0.0.0.0:8000"}, {"listen_address": "[::]:8000"},
    {"listen_address": "example.invalid:8000", "honeypot_expose": True},
    {"honeypot_expose": "false"}, {"honeypot_log_body_snippet_bytes": 1},
    {"honeypot_log_max_bytes": -1},
])
def test_invalid(tmp_path, changes):
    with pytest.raises(op.ValidationError):
        config(tmp_path, **changes)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_private_paths(tmp_path):
    db = tmp_path / "events.db"
    db.touch()
    db.chmod(0o666)
    with pytest.raises(op.ValidationError, match="world-writable"):
        op.validate_storage_permissions(config(tmp_path))
    op.validate_storage_permissions(config(tmp_path), allow_permissive_db=True)
    for name in ("events.db", "events.db-wal", "events.db-shm"):
        with pytest.raises(op.ValidationError):
            config(tmp_path, honeypot_log_path=str(tmp_path / name))
    log = tmp_path / "log"
    log.symlink_to(db)
    with pytest.raises(op.ValidationError):
        config(tmp_path, honeypot_log_path=str(log))
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    with pytest.raises(op.ValidationError, match="log directory"):
        op.validate_storage_permissions(config(tmp_path, honeypot_log_path=str(shared/"events")),
                                        allow_permissive_db=True)


@asynccontextmanager
async def listener(tmp_path, monkeypatch, **changes):
    """Start the actual capture loop. Only the test client may connect."""
    cfg = config(tmp_path, **changes)
    ready = asyncio.Event()
    attempts = []
    start = hp.web.TCPSite.start
    client = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=3))
    connect = socket.socket.connect

    def forbidden(*args, **kwargs):
        attempts.append("outbound")
        raise AssertionError("unexpected outbound call")

    def guarded(sock, address):
        if address != ("127.0.0.1", port):
            forbidden()
        return connect(sock, address)

    async def loopback(site):
        nonlocal port
        # Never actually expose a test listener, including the opt-in test.
        site._host, site._port = "127.0.0.1", 0
        await start(site)
        port = site._server.sockets[0].getsockname()[1]
        ready.set()

    port = None
    with monkeypatch.context() as patch:
        patch.setattr(hp.web.TCPSite, "start", loopback)
        patch.setattr(aiohttp, "ClientSession", forbidden)
        patch.setattr(socket, "getaddrinfo", forbidden)
        patch.setattr(socket.socket, "connect", guarded)
        patch.setattr(capture, "_forward_upstream", forbidden)
        task = asyncio.create_task(capture.start_capture_loop(cfg))
        started = asyncio.create_task(ready.wait())
        try:
            await asyncio.wait((task, started), timeout=5, return_when=asyncio.FIRST_COMPLETED)
            if task.done():
                await task
            assert ready.is_set()
            yield client, f"http://127.0.0.1:{port}"
        finally:
            started.cancel()
            await client.close()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert not attempts


@pytest.mark.asyncio
async def test_live_honeypot_mode_follows_database(tmp_path, monkeypatch):
    db = tmp_path / "events.db"
    async with listener(tmp_path, monkeypatch) as (client, base):
        assert (await client.get(base + "/ordinary")).status == 200
        assert build_report(str(db))["listener_mode"] == "honeypot"
        if os.name == "posix":
            link = tmp_path / "renamed.db"
            link.symlink_to(db)
            assert build_report(str(link))["listener_mode"] == "honeypot"
    renamed = db.rename(tmp_path / "archive.db")
    assert build_report(str(renamed))["listener_mode"] == "honeypot"


def test_read_only_legacy_rules_remain_local(tmp_path):
    db = tmp_path / "legacy.db"
    with Storage(db) as storage:
        bootstrap.install_vendor_patterns(storage)
    with Storage.open_readonly(db) as reader:
        assert reader.bind_listener("proxy") is None
        assert reader.patterns_active()
    assert build_report(str(db))["listener_mode"] is None


@pytest.mark.asyncio
async def test_routing(tmp_path, monkeypatch):
    async with listener(tmp_path, monkeypatch) as (client, base):
        for path in ("/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/"):
            response = await client.get(base + path)
            assert response.status == 200
            assert await response.read() != hp.GENERIC
        for path in ("/hello", "/wp-login.phpx", "/.git/configuration", "/%3Cscript%3E?x=abc"):
            response = await client.get(base + path)
            assert response.status == 200 and await response.read() == hp.GENERIC
        head = await client.head(base + "/hello")
        assert head.status == 200 and not await head.read()
        assert head.content_length == len(hp.GENERIC)
        rejected = await client.put(base + "/")
        assert rejected.status == 405 and rejected.headers["Allow"] == "GET, HEAD, POST"
    hits = records(tmp_path)
    assert [e["outcome"] for e in hits] == ["matched"]*4 + ["unmatched"]*5 + ["method_not_allowed"]
    assert rows(tmp_path, "SELECT probe_count, legit_count FROM sources") == [(4, 5)]
    assert rows(tmp_path, "SELECT sum(upstream_passed) FROM probes") == [(0,)]


@pytest.mark.asyncio
async def test_landings(tmp_path, monkeypatch):
    async with listener(tmp_path, monkeypatch) as (client, base):
        headers = {"User-Agent": "artex-recon/1.0"}
        response = await client.get(base + "/", headers=headers, max_redirects=2)
        assert [r.status for r in response.history] == [302]
        assert response.status == 200
        for path in mirror._HONEYPOT_REDIRECTS:
            r = await client.get(base + path, headers=headers, allow_redirects=False)
            assert r.status == 200
    assert [e["status"] for e in records(tmp_path)] == [302] + [200]*6


@pytest.mark.asyncio
async def test_private_events(tmp_path, monkeypatch, capsys):
    secret = "synthetic-value-718"
    data = f"log=demo&pwd={secret}"
    headers = {"X-Forwarded-For": "192.0.2.1", "Cookie": secret, "Authorization": secret,
               "X-Custom": secret, "Content-Type": "application/x-www-form-urlencoded",
               "User-Agent": "test\tred"}
    async with listener(tmp_path, monkeypatch) as (client, base):
        for path in ("/wp-login.php", "/admin/login", "/administrator/", "/phpmyadmin/"):
            r = await client.post(base + path + "?x=" + secret, data=data, headers=headers)
            body = await r.text()
            assert r.status == 200 and secret not in body and "<form" in body
        multipart = aiohttp.FormData()
        multipart.add_field("photo", secret.encode(), filename=secret)
        await client.post(base + "/%0D%0Alog", data=multipart)
    hits = records(tmp_path)
    assert hits[-1]["form_field_names"] == ["photo"] and hits[-1]["path"] == "/log"
    for event in hits[:-1]:
        assert event["form_field_names"] == ["log", "pwd"]
        assert event["query_present"] and event["body_bytes_read"] == len(data)
        assert event["pattern_id"] and event["outcome"] == "matched"
        assert event["source_ip"] == "127.0.0.1" and event["user_agent"] == "testred"
    stdout, stderr = capsys.readouterr()
    assert "pattern_match" in stdout and "wp-login.php" not in stdout
    assert "\x1b" not in stdout and secret not in stdout + stderr + json.dumps(hits)
    assert rows(tmp_path, "SELECT count(*) FROM alerts")[0][0] >= 1
    for raw, in rows(tmp_path, "SELECT request_json FROM probes"):
        meta = json.loads(raw)
        assert set(meta["headers"]) <= {"User-Agent", "Content-Type", "Content-Length"}
        assert not meta["query_string"] and not meta["body_snippet"]
    for file in tmp_path.iterdir():
        assert secret.encode() not in file.read_bytes()


async def raw(base, wire):
    reader, writer = await asyncio.open_connection("127.0.0.1", int(base.rsplit(":", 1)[1]))
    try:
        writer.write(wire)
        await writer.drain()
        return await asyncio.wait_for(reader.read(), 2)
    finally:
        writer.close()
        await writer.wait_closed()


@pytest.mark.asyncio
async def test_sizes_and_parser(tmp_path, monkeypatch, capsys):
    async with listener(tmp_path, monkeypatch) as (client, base):
        for size in (65536, 65537, 130000):
            r = await client.post(base + "/", data=b"a" * size)
            assert r.status == 200 and await r.read() == hp.GENERIC
        async def chunks():
            for _ in range(9):
                yield b"x" * 8192
        r = await client.post(base + "/", data=chunks())
        assert r.status == 200
        reply = await raw(base, b"POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 1048577\r\n\r\n")
        assert b" 413 " in reply
        for path in (b"a"*2048, b"%20"*700):
            assert b" 414 " in await raw(base, b"GET /" + path + b" HTTP/1.1\r\nHost: test\r\n\r\n")
        for start in (b"GET /" + b"a"*8300 + b" HTTP/1.1", b"GET / HTTP/1.1\r\nX: " + b"a"*8300,
                      b"GET / HTTP/1.1" + b"\r\nX: a"*130):
            reply = await raw(base, start + b"\r\nHost: test\r\n\r\n")
            assert b" 400 " in reply and b"aaaa" not in reply
    hits = records(tmp_path)
    assert [e["status"] for e in hits] == [200]*4 + [413, 414, 414]
    assert [e["body_truncated"] for e in hits[:4]] == [False, True, True, True]
    assert all(e["body_bytes_read"] == 65536 for e in hits[:4])
    assert hits[4]["outcome"] == "too_large" and hits[4]["body_bytes_read"] == 0
    assert len(hits[5]["path"]) == 512
    assert "aaaa" not in capsys.readouterr().err


@pytest.mark.asyncio
async def test_deadline_and_concurrency(tmp_path, monkeypatch):
    monkeypatch.setattr(hp, "MAX_ACTIVE", 1)
    monkeypatch.setattr(hp, "SECONDS", 0.4)
    async with listener(tmp_path, monkeypatch) as (client, base):
        reader, writer = await asyncio.open_connection("127.0.0.1", int(base.rsplit(":", 1)[1]))
        try:
            writer.write(b"POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 20\r\n\r\na")
            await writer.drain()
            await asyncio.sleep(0.05)
            assert (await client.get(base)).status == 429
            await asyncio.wait_for(reader.read(), 1)
            assert reader.at_eof()
            assert (await client.get(base)).status == 200
            assert await raw(base, b"GET / HTTP/1.1\r\n") == b""
        finally:
            writer.close()
            await writer.wait_closed()
    assert [e["outcome"] for e in records(tmp_path)] == ["rate_limited", "error", "unmatched"]


@pytest.mark.asyncio
async def test_limits_and_flood(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(hp, "PER_SOURCE", 2)
    monkeypatch.setattr(hp.classify, "FLOOD_THRESHOLD", 4)
    async with listener(tmp_path, monkeypatch) as (client, base):
        assert [(await client.get(base)).status for _ in range(5)] == [200, 200, 429, 429, 429]
    assert [e["status"] for e in records(tmp_path)] == [200, 200, 429, 429, 429]
    assert capsys.readouterr().out.count("flood_active") == 1
    assert rows(tmp_path, "SELECT kind FROM alerts") == [("flood_active",)]
    admission = hp.Admission()
    for i in range(hp.MAX_SOURCES + 10):
        assert admission.check(str(i), 1)[0] == (i < hp.GLOBAL)
    assert len(admission.sources) == hp.MAX_SOURCES
    assert admission.check("0", 12)[0]


@pytest.mark.asyncio
@pytest.mark.parametrize("stage", ["classify", "render", "oversize"])
async def test_static_error(tmp_path, monkeypatch, stage):
    def fail(*args):
        raise RuntimeError("failure")
    if stage == "classify":
        monkeypatch.setattr(hp.classify, "classify", fail)
    elif stage == "render":
        monkeypatch.setattr(mirror, "fire_mirror", fail)
    else:
        monkeypatch.setattr(mirror, "fire_mirror", lambda *_: {"body": "a"*65537})
    async with listener(tmp_path, monkeypatch) as (client, base):
        r = await client.get(base + "/.env")
        assert r.status == 503 and await r.read() == b"Service unavailable"
    assert records(tmp_path)[0]["outcome"] == "error"


@pytest.mark.asyncio
async def test_log_failure_and_exposure(tmp_path, monkeypatch, caplog):
    async with listener(tmp_path, monkeypatch, honeypot_log_path=str(tmp_path / "missing/log"),
                        listen_address="0.0.0.0:8080", honeypot_expose=True) as (client, base):
        for _ in range(3):
            assert (await client.get(base)).status == 200
    assert caplog.text.count("log unavailable") == 1
    assert "non-loopback" in caplog.text
    assert rows(tmp_path, "SELECT count(*) FROM probes") == [(3,)]


def test_rotation(tmp_path):
    path = tmp_path / "events"
    for number in range(7):
        logs.append_line(path, 14, {"number": number})
    assert len(list(tmp_path.iterdir())) == 4
    for i in range(4):
        file = path if i == 0 else Path(f"{path}.{i}")
        assert json.loads(file.read_text()) == {"number": 6-i}
        if os.name == "posix":
            assert stat.S_IMODE(file.stat().st_mode) == 0o600
    assert logs.clean("\x1b[31mtest\r\n\x00", 256) == "test"
    assert hp._names("application/x-www-form-urlencoded", (b"z"*100 + b"=a&")*20) == ["z"*64]*10


@pytest.mark.asyncio
async def test_drops(tmp_path):
    writer = logs.LocalEvents(config(tmp_path), None)
    writer.queue = asyncio.Queue(maxsize=1)
    for i in range(4):
        writer.submit({"source_ip": "127.0.0.1", "pattern_id": None}, None, "", False)
    while not writer.queue.empty():
        await asyncio.sleep(0)
    writer.submit({"source_ip": "127.0.0.1", "pattern_id": None}, None, "", False)
    await writer.close()
    assert [e["dropped_logs_since_last"] for e in records(tmp_path)] == [0, 3]


@pytest.mark.asyncio
@pytest.mark.parametrize("state", ["normal", "readonly", "unavailable"])
async def test_policy_and_fallback(tmp_path, monkeypatch, state):
    db = tmp_path / "events.db"
    if state != "unavailable":
        storage = Storage(db)
        bootstrap.install_vendor_patterns(storage)
        rule = next(p for p in storage.patterns_active() if p["id"] == "env_file_probe")
        storage.patterns_upsert(dict(rule, expires_at=1))
        storage.close()
    if state != "normal":
        def fail(*args, **kwargs):
            raise OSError("read only")
        monkeypatch.setattr(Storage, "__init__", fail)
    async with listener(tmp_path, monkeypatch) as (client, base):
        r = await client.get(base + "/.env")
        assert (await r.read() == hp.GENERIC) == (state != "unavailable")
        assert (await client.get(base + "/.git/config")).status == 200
    assert records(tmp_path)[1]["pattern_id"] == "git_config_probe"
    if state == "readonly":
        assert rows(tmp_path, "SELECT count(*) FROM probes") == [(0,)]


def test_report(tmp_path, monkeypatch, capsys):
    db = str(tmp_path / "events.db")
    Storage(db).close()
    args = ["--db", db, "report"]
    monkeypatch.setattr(op, "deliver_alert", lambda *_: pytest.fail("unexpected delivery"))
    cli.main(args)
    assert capsys.readouterr().out
    with pytest.raises(SystemExit) as exc:
        cli.main(args + ["--send", "--config", str(EXAMPLE)])
    assert exc.value.code != 0
    assert "disabled in honeypot" in capsys.readouterr().err
    proxy = tmp_path / "proxy.json"
    proxy.write_text(json.dumps(dict(node_id="test", listen_address="127.0.0.1:8080",
                                     upstream_target="http://127.0.0.1:9")))
    # A pre-upgrade database has no marker. Merely opening or reporting it
    # must never opt it into delivery.
    with pytest.raises(SystemExit) as exc:
        cli.main(args + ["--send", "--config", str(proxy)])
    assert exc.value.code != 0
    assert "marked by a proxy listener" in capsys.readouterr().err


@pytest.mark.asyncio
async def test_continue_and_headers(tmp_path, monkeypatch):
    async with listener(tmp_path, monkeypatch) as (client, base):
        r = await client.post(base + "/wp-login.php", data={"a": "demo"}, expect100=True)
        assert r.status == 200
        r = await client.head(base + "/.git/config")
        assert r.status == 200 and r.content_length and await r.read() == b""
        r = await client.post(base + "/", data=b"x"*5000, headers={"Content-Encoding": "gzip"})
        assert r.status == 200
    assert records(tmp_path)[0]["form_field_names"] == ["a"]
    assert records(tmp_path)[2]["body_bytes_read"] == 5000


def test_packaged_example_matches_readme():
    readme = (EXAMPLE.parents[2] / "README.md").read_text()
    assert EXAMPLE.read_text() in readme
    assert op.load_config(str(EXAMPLE))["mode"] == "honeypot"


@pytest.mark.asyncio
@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
async def test_direct_start_checks_log_directory(tmp_path):
    tmp_path.chmod(0o777)
    try:
        with pytest.raises(op.ValidationError, match="log directory"):
            await capture.start_capture_loop(config(tmp_path))
        assert not (tmp_path / "events.db").exists()
    finally:
        tmp_path.chmod(0o700)
