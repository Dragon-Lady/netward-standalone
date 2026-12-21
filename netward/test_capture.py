"""
Net Ward -- capture layer tests.
Tests the routing pipeline end-to-end using aiohttp.test_utils.TestClient.
Mirror and storage layers are stubbed.
"""
from __future__ import annotations

import asyncio
import logging
import threading
import time
from collections import deque

import pytest
import aiohttp
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from yarl import URL

import netward.capture as cap_mod
from netward.capture import _make_handler
from netward.schema import OperatorConfig
from netward.storage import Storage

_ALERT_DISPATCHER_KEY = web.AppKey("alert_dispatcher", cap_mod._AlertDispatcher)


@pytest.mark.asyncio
@pytest.mark.parametrize('variant', range(5))
async def test_unmatched_outage_is_503_for_every_default_variant(variant, monkeypatch):
    storage = _MockStorage()
    monkeypatch.setattr(cap_mod, '_select_default_mirror',
                        lambda *_: cap_mod._DEFAULT_MIRROR_VARIANTS[variant])
    async def unavailable(*args, **kwargs):
        return None
    monkeypatch.setattr(cap_mod, '_forward_upstream', unavailable)
    client, session = await _make_client(_config(), storage)
    try:
        response = await client.get('/monitor-coral')
        assert response.status == 503
        assert response.headers['Cache-Control'] == 'no-store'
        await asyncio.sleep(0.02)
        logged = storage.probes[-1]
        assert not logged['mirror_fired']
        assert not logged['upstream_passed']
        assert logged['classification'] == 'unknown'
    finally:
        await client.app[_ALERT_DISPATCHER_KEY].close()
        await client.close()
        await session.close()


@pytest.mark.asyncio
async def test_classifier_failure_with_unavailable_upstream_is_503(monkeypatch):
    storage = _MockStorage()
    def broken(*args, **kwargs):
        raise RuntimeError('test classifier fault')
    async def unavailable(*args, **kwargs):
        return None
    monkeypatch.setattr(cap_mod._classify_mod, 'classify', broken)
    monkeypatch.setattr(cap_mod, '_forward_upstream', unavailable)
    client, session = await _make_client(_config(), storage)
    try:
        response = await client.get('/monitor-coral')
        assert response.status == 503
        await asyncio.sleep(0.02)
        assert not storage.probes[-1]['mirror_fired']
    finally:
        await client.app[_ALERT_DISPATCHER_KEY].close()
        await client.close()
        await session.close()


@pytest.mark.asyncio
@pytest.mark.parametrize('target', [
    '/preview-coral//.env', '/preview-coral/%2f.env', '/%2egit//config',
    '/.env.', '/.env%2e', '/.env%00', '/.env%20', '/.env;', '/.env;.js',
    '/.env::$data', '/.git/config;', '/xmlrpc.php;', '/wp-login.php;x',
    '/preview-coral/../.git/config', '/preview-coral/..%2f.git/config',
    '/preview-coral/%2e%2e/.git/config', '/./.git/config', '/.git/./config',
    '/preview-coral/..%2fwp-login.php',
    '/preview-coral/%2e%2e/.ENV.%00%20;download=1',
    '/preview-coral/../.git/config::$DaTa.%20',
    '/preview-coral/../phpinfo.php.%09', '/.env./.',
    '/preview-coral/../.git/config;download=1/?q=public',
    '/.env/child-coral/..;navigation', '/.env/child-coral/..',
])
async def test_wire_path_variants_match_existing_rules(tmp_path, target):
    from netward.bootstrap import install_vendor_patterns
    storage = Storage(tmp_path/'wire.db')
    install_vendor_patterns(storage)
    client, session = await _make_client(_config(), storage)
    try:
        response = await _raw_get(client, target)
        assert response.startswith(b'HTTP/1.1 200')
        await asyncio.sleep(0.02)
        logged = storage._conn.execute('SELECT mirror_fired,upstream_passed FROM probes').fetchone()
        assert tuple(logged) == (1,0)
    finally:
        await client.app[_ALERT_DISPATCHER_KEY].close()
        await client.close()
        await session.close()
        storage.close()


@pytest.mark.asyncio
@pytest.mark.parametrize('target', [
    '/catalog-coral//item/%2F%3F%23?q=a%2Bb&q=%2F&empty=',
    '/catalog-coral/../items/./entry.;view=full',
    '/catalog-coral/%2e%2e/items/item%00', '/items/item%20',
    '/items/item::$DaTa', '/items/item%2e%20;view=full?q=UPPER%2BValue',
    '/docs/phpinfo.;reader', '/.git/config/../../index.html',
    '/.env/../healthz', '/.env/..;navigation',
    '/.well-known/./security.txt', '/api/v1/../users;page=2',
])
async def test_matching_normalization_does_not_rewrite_upstream_target(mock_storage, target):
    from netward.bootstrap import load_vendor_data
    mock_storage.patterns = [p for p in load_vendor_data()['patterns'] if p.get('expires_at') is None]
    seen = []
    async def upstream(request):
        seen.append(request.raw_path)
        return web.Response(text='application response')
    runner, port = await _spin_upstream(upstream)
    client, session = await _make_client(_config(f'http://127.0.0.1:{port}/base'), mock_storage)
    try:
        response = await _raw_get(client, target)
        assert response.startswith(b'HTTP/1.1 200')
        assert b'application response' in response
        assert seen == ['/base'+target]
    finally:
        await client.app[_ALERT_DISPATCHER_KEY].close()
        await client.close()
        await session.close()
        await runner.cleanup()


@pytest.mark.asyncio
@pytest.mark.parametrize('pattern_id,target', [
    ('env_file_probe', '/preview-coral/../.env.%00%20;download=1'),
    ('env_file_probe', '/.env::$DaTa?x=a%2Bb&x=UPPER'),
    ('git_config_probe', '/preview-coral/..%2f.git/config;download=1'),
    ('wordpress_admin_probe', '/preview-coral/%2e%2e/wp-login.php;x'),
    ('wordpress_xmlrpc_probe', '/xmlrpc.php;'),
])
async def test_disabled_probe_variants_forward_raw_target(tmp_path, pattern_id, target):
    from netward.bootstrap import install_vendor_patterns
    storage = Storage(tmp_path / 'disabled-wire.db')
    install_vendor_patterns(storage)
    changed = storage._conn.execute('UPDATE patterns SET expires_at=1 WHERE id=?', (pattern_id,))
    assert changed.rowcount == 1
    seen = []
    async def upstream(request):
        seen.append(request.raw_path)
        return web.Response(text='application response')
    runner, port = await _spin_upstream(upstream)
    client, session = await _make_client(_config(f'http://127.0.0.1:{port}'), storage)
    try:
        response = await _raw_get(client, target)
        assert response.startswith(b'HTTP/1.1 200')
        assert b'application response' in response
        assert seen == [target]
    finally:
        await client.app[_ALERT_DISPATCHER_KEY].close()
        await client.close()
        await session.close()
        await runner.cleanup()
        storage.close()


@pytest.mark.asyncio
async def test_absolute_request_target_keeps_configured_upstream(mock_storage):
    seen = []
    async def upstream(request):
        seen.append(request.raw_path)
        return web.Response(text='configured origin')
    runner, port = await _spin_upstream(upstream)
    client, session = await _make_client(_config(f'http://127.0.0.1:{port}'), mock_storage)
    try:
        reader, writer = await asyncio.open_connection('127.0.0.1',client.server.port)
        writer.write(b'GET http://outside.example.invalid/catalog//item?x=a%2Bb HTTP/1.1\r\n'
                     b'Host: outside.example.invalid\r\nConnection: close\r\n\r\n')
        await writer.drain()
        response = await reader.read()
        writer.close()
        await writer.wait_closed()
        assert response.startswith(b'HTTP/1.1 200')
        assert b'configured origin' in response
        assert seen == ['/catalog//item?x=a%2Bb']
    finally:
        await client.app[_ALERT_DISPATCHER_KEY].close()
        await client.close()
        await session.close()
        await runner.cleanup()


@pytest.mark.asyncio
async def test_listener_setup_failure_closes_owned_storage(tmp_path, monkeypatch):
    import netward.storage as storage_mod
    storage = Storage(tmp_path/'startup.db')
    monkeypatch.setattr(storage_mod, 'Storage', lambda *a, **kw: storage)
    async def fail_start(self):
        raise OSError('test bind failure')
    monkeypatch.setattr(web.TCPSite, 'start', fail_start)
    with pytest.raises(OSError, match='bind failure'):
        await cap_mod.start_capture_loop(_config())
    import sqlite3
    with pytest.raises(sqlite3.ProgrammingError):
        storage._conn.execute('SELECT 1')


# ---------------------------------------------------------------------------
# Stubs
# ---------------------------------------------------------------------------

class _MockStorage:
    def __init__(self):
        self.sources: dict = {}
        self.patterns: list = []
        self.probes: list = []
        self.mirror_responses: dict = {}

    def sources_lookup(self, ip: str):
        return self.sources.get(ip)

    def sources_upsert(self, source):
        self.sources[source["ip_address"]] = source

    def patterns_active(self):
        return list(self.patterns)

    def probes_log(self, probe):
        self.probes.append(probe)

    def mirror_response_lookup(self, mr_id: str):
        return self.mirror_responses.get(mr_id)

    def alerts_recent(self, window_secs: int):
        return []

    def alerts_upsert(self, alert):
        pass


def _config(upstream: str = "http://127.0.0.1:59999") -> OperatorConfig:
    return {
        "node_id": "test-node",
        "upstream_target": upstream,
        "listen_address": "0.0.0.0:8080",
        "mirror_intensity_default": "minimal",
        "mesh_enabled": False,
        "alert_channels": [],
    }


def _wp_admin_pattern() -> dict:
    return {
        "id": "pat-wp-admin",
        "kind": "path",
        "signature": r"^/wp-admin\b",
        "description": "WordPress admin probe",
        "severity": "warn",
        "origin": "vendor",
        "created_at": time.time(),
        "match_count": 0,
        "confidence": 0.95,
        "mirror_response_id": None,
        "mutation_generation": 0,
    }


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def clear_module_state():
    """Reset module-level rate windows between tests."""
    cap_mod._rate_windows.clear()
    cap_mod._storage_warnings.clear()
    yield
    cap_mod._rate_windows.clear()


@pytest.fixture
def mock_storage():
    return _MockStorage()


@pytest.fixture
def stub_mirror(monkeypatch):
    """Replace fire_mirror with a fixed detectable response."""
    def _fire(probe, mr):
        return {
            "status": 200,
            "headers": {"Content-Type": "application/json"},
            "body": '{"netward":"mirrored"}',
        }
    monkeypatch.setattr("netward.capture._mirror_mod.fire_mirror", _fire)


async def _make_client(config: OperatorConfig, storage) -> tuple[TestClient, aiohttp.ClientSession]:
    connector = aiohttp.TCPConnector()
    session = aiohttp.ClientSession(connector=connector)
    handler_func = _make_handler(config, storage, session)

    @web.middleware
    async def catch_all(request: web.Request, handler) -> web.Response:
        return await handler_func(request)

    app = web.Application(middlewares=[catch_all])
    app[_ALERT_DISPATCHER_KEY] = handler_func.alert_dispatcher
    client = TestClient(TestServer(app))
    await client.start_server()
    return client, session


async def _raw_get(client, target):
    """Send the supplied target without client-side URL normalisation."""
    reader, writer = await asyncio.open_connection('127.0.0.1', client.server.port)
    try:
        writer.write(('GET ' + target + ' HTTP/1.1\r\nHost: localhost\r\n'
                      'Connection: close\r\n\r\n').encode('ascii'))
        await writer.drain()
        return await reader.read()
    finally:
        writer.close()
        await writer.wait_closed()


@pytest.mark.asyncio
async def test_matched_requests_record_and_deliver_one_deduplicated_alert(tmp_path):
    storage = Storage(tmp_path / "alerts.db")
    storage.patterns_upsert(_wp_admin_pattern())
    client, session = await _make_client(_config(), storage)
    try:
        for _ in range(2):
            response = await client.get("/wp-admin/")
            await response.read()
        for _ in range(50):
            alerts = storage.alerts_recent(time.time(), 60)
            if alerts and alerts[0]["delivered_to"]:
                break
            await asyncio.sleep(0.02)
        assert len(alerts) == 1
        assert alerts[0]["kind"] == "pattern_match"
        assert alerts[0]["pattern_id"] == "pat-wp-admin"
        assert alerts[0]["count"] == 2
        assert alerts[0]["delivered_to"] == ["stdout"]
    finally:
        await client.app[_ALERT_DISPATCHER_KEY].close()
        await client.close()
        await session.close()
        storage.close()


@pytest.mark.asyncio
async def test_slow_alert_delivery_does_not_hold_proxy_response(tmp_path, monkeypatch):
    storage = Storage(tmp_path / "slow-alert.db")
    storage.patterns_upsert(_wp_admin_pattern())
    entered = threading.Event()
    release = threading.Event()
    def slow_delivery(alert, config, channels):
        entered.set()
        release.wait(timeout=5)
        return ["stdout"]
    monkeypatch.setattr(cap_mod._operator, "deliver_alert", slow_delivery)
    client, session = await _make_client(_config(), storage)
    try:
        response = await asyncio.wait_for(client.get("/wp-admin/"), timeout=1)
        await response.read()
        assert response.status in {200, 429, 503}
        assert await asyncio.to_thread(entered.wait, 1)
        assert storage.alerts_recent(time.time(), 60)[0]["delivered_to"] == []
    finally:
        release.set()
        await client.app[_ALERT_DISPATCHER_KEY].close()
        await client.close()
        await session.close()
        storage.close()


@pytest.mark.asyncio
async def test_flood_threshold_records_critical_alert(tmp_path):
    storage = Storage(tmp_path / "flood-alert.db")
    source = {
        "id": "flood-source", "ip_address": "127.0.0.1", "reputation": "neutral",
        "first_seen": time.time(), "last_seen": time.time(),
        "probe_count": 0, "legit_count": 0, "notes": [],
    }
    storage.sources_upsert(source)
    cap_mod._rate_windows[source["id"]] = deque([time.time()] * 999, maxlen=2000)
    client, session = await _make_client(_config(), storage)
    try:
        response = await client.get("/ordinary-path")
        await response.read()
        await client.app[_ALERT_DISPATCHER_KEY].close()
        alerts = storage.alerts_recent(time.time(), 60)
        assert len(alerts) == 1
        assert alerts[0]["kind"] == "flood_active"
        assert alerts[0]["severity"] == "critical"
        assert alerts[0]["pattern_id"] is None
        assert alerts[0]["delivered_to"] == ["stdout"]
    finally:
        await client.close()
        await session.close()
        storage.close()


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_legit_request_forwarded_upstream(mock_storage):
    """
    No patterns, no flood -> classification=unknown -> forwards to upstream.
    If the upstream is unreachable, the request receives an honest 503.
    """
    client, session = await _make_client(_config(upstream="http://127.0.0.1:59997"), mock_storage)
    try:
        resp = await client.get("/api/v1/status")
        assert resp.status == 503
        await asyncio.sleep(0.05)  # let fire-and-forget probe log flush
        assert len(mock_storage.probes) > 0
        logged = mock_storage.probes[-1]
        assert logged["classification"] == "unknown"
        assert logged["upstream_passed"] is False
        assert logged["mirror_fired"] is False
    finally:
        await client.close()
        await session.close()


@pytest.mark.asyncio
async def test_probe_match_fires_mirror(mock_storage, stub_mirror):
    """
    Request matching a path pattern returns mirror response, not upstream 502.
    """
    mock_storage.patterns = [_wp_admin_pattern()]
    client, session = await _make_client(_config(), mock_storage)
    try:
        resp = await client.get("/wp-admin/login.php")
        assert resp.status == 200
        body = await resp.text()
        assert "mirrored" in body
        await asyncio.sleep(0.05)
        assert len(mock_storage.probes) > 0
        logged = mock_storage.probes[-1]
        assert logged["classification"] == "probe"
        assert logged["mirror_fired"] is True
    finally:
        await client.close()
        await session.close()


@pytest.mark.asyncio
async def test_flood_with_probe_path_fires_mirror(mock_storage, stub_mirror):
    """
    Source in flood state (1000 hits in window) hitting a probe-shaped path
    still receives a mirror response (B1 semantics: pattern match drives mirror,
    flood state labels classification but does not change routing).
    """
    now = time.time()
    source_id = "flood-test-source"
    mock_storage.sources["127.0.0.1"] = {
        "id": source_id,
        "ip_address": "127.0.0.1",
        "reputation": "neutral",
        "first_seen": now,
        "last_seen": now,
        "probe_count": 0,
        "legit_count": 0,
        "notes": [],
    }
    mock_storage.patterns = [_wp_admin_pattern()]
    # 1000 timestamps within the last 0.5 s -> just at FLOOD_THRESHOLD (1000/10s)
    cap_mod._rate_windows[source_id] = deque([now - 0.1] * 1000, maxlen=2000)

    client, session = await _make_client(_config(), mock_storage)
    try:
        resp = await client.get("/wp-admin/")   # probe-shaped path → pattern match
        assert resp.status == 200               # stub_mirror always returns 200
        body = await resp.text()
        assert "mirrored" in body
        await asyncio.sleep(0.05)
        assert len(mock_storage.probes) > 0
        logged = mock_storage.probes[-1]
        assert logged["classification"] == "flood"
        assert logged["mirror_fired"] is True
    finally:
        await client.close()
        await session.close()


@pytest.mark.asyncio
async def test_flood_without_probe_path_passes_through(mock_storage):
    """
    Source in flood state hitting a non-probe path still reaches upstream (B1).
    Upstream unavailable here → 503, but classification is
    still 'flood' and the probe log shows the pass-through attempt.
    """
    now = time.time()
    source_id = "flood-test-source"
    mock_storage.sources["127.0.0.1"] = {
        "id": source_id,
        "ip_address": "127.0.0.1",
        "reputation": "neutral",
        "first_seen": now,
        "last_seen": now,
        "probe_count": 0,
        "legit_count": 0,
        "notes": [],
    }
    # No patterns installed — try upstream, then 503 if it is unavailable.
    cap_mod._rate_windows[source_id] = deque([now - 0.1] * 1000, maxlen=2000)

    client, session = await _make_client(_config(upstream="http://127.0.0.1:59995"), mock_storage)
    try:
        resp = await client.get("/api/health")
        assert resp.status == 503
        await asyncio.sleep(0.05)
        assert len(mock_storage.probes) > 0
        logged = mock_storage.probes[-1]
        assert logged["classification"] == "flood"
    finally:
        await client.close()
        await session.close()


@pytest.mark.asyncio
async def test_no_match_routes_upstream(mock_storage):
    """
    Pattern installed but path doesn't match -> unknown -> upstream.
    If upstream is unavailable, Net Ward returns 503 without logging a mirror.
    """
    mock_storage.patterns = [_wp_admin_pattern()]
    client, session = await _make_client(_config(upstream="http://127.0.0.1:59996"), mock_storage)
    try:
        resp = await client.get("/totally/legitimate/endpoint")
        assert resp.status == 503
        await asyncio.sleep(0.05)
        assert len(mock_storage.probes) > 0
        logged = mock_storage.probes[-1]
        assert logged["classification"] == "unknown"
        assert logged["mirror_fired"] is False
        assert logged["upstream_passed"] is False
    finally:
        await client.close()
        await session.close()


# ---------------------------------------------------------------------------
# Fail-open classifier / mirror crashes
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_classifier_crash_fail_opens_and_logs(mock_storage, monkeypatch, caplog):
    """A classifier exception must still reach upstream and be logged."""
    served: list[str] = []

    async def upstream_ok(request):
        served.append(request.path)
        return web.Response(text="from upstream")

    def boom(*_args, **_kwargs):
        raise RuntimeError("classifier exploded")

    monkeypatch.setattr(cap_mod._classify_mod, "classify", boom)
    caplog.set_level(logging.ERROR, logger="netward.capture")

    runner, port = await _spin_upstream(upstream_ok)
    try:
        client, session = await _make_client(
            _config(upstream=f"http://127.0.0.1:{port}"), mock_storage
        )
        try:
            resp = await client.get("/api/status")
            assert resp.status == 200
            assert await resp.text() == "from upstream"
            assert served == ["/api/status"]
            assert any(
                "classifier failed" in rec.getMessage().lower()
                for rec in caplog.records
            )
        finally:
            await client.close()
            await session.close()
    finally:
        await runner.cleanup()


@pytest.mark.asyncio
async def test_mirror_render_failure_fail_opens_and_logs(mock_storage, monkeypatch, caplog):
    """A mirror-render exception must still reach upstream and be logged."""
    served: list[str] = []

    async def upstream_ok(request):
        served.append(request.path)
        return web.Response(text="from upstream")

    def boom(_probe, _mr):
        raise RuntimeError("mirror exploded")

    monkeypatch.setattr("netward.capture._mirror_mod.fire_mirror", boom)
    mock_storage.patterns = [_wp_admin_pattern()]
    caplog.set_level(logging.ERROR, logger="netward.capture")

    runner, port = await _spin_upstream(upstream_ok)
    try:
        client, session = await _make_client(
            _config(upstream=f"http://127.0.0.1:{port}"), mock_storage
        )
        try:
            resp = await client.get("/wp-admin/login.php")
            assert resp.status == 200
            assert await resp.text() == "from upstream"
            assert served == ["/wp-admin/login.php"]
            assert any(
                "mirror render failed" in rec.getMessage().lower()
                for rec in caplog.records
            )
        finally:
            await client.close()
            await session.close()
    finally:
        await runner.cleanup()


@pytest.mark.asyncio
async def test_upstream_body_read_failure_fail_opens(mock_storage, monkeypatch, caplog):
    """An unreadable request body must fail open, not 500 the request path."""

    async def boom(self):
        raise RuntimeError("private-upstream.example?token=synthetic-sensitive-value")

    monkeypatch.setattr(web.Request, "read", boom)
    client, session = await _make_client(
        _config(upstream="http://127.0.0.1:59993"), mock_storage
    )
    try:
        resp = await client.get("/api/status")
        assert resp.status != 500
        assert resp.status == 503
        body = await resp.text()
        assert "upstream forwarding failed" in caplog.text
        assert "RuntimeError" in caplog.text
        for secret in ("private-upstream.example", "synthetic-sensitive-value"):
            assert secret not in caplog.text and secret not in body
    finally:
        await client.close()
        await session.close()


def test_default_mirror_pick_is_stable():
    first = cap_mod._select_default_mirror("src-stable", "/healthz")
    second = cap_mod._select_default_mirror("src-stable", "/healthz")
    assert first["id"] == second["id"]
    assert first is cap_mod._select_default_mirror("src-stable", "/healthz")


# ---------------------------------------------------------------------------
# Fail-open storage reads (v0.4.7 review)
# ---------------------------------------------------------------------------

class _FailingReadStorage(_MockStorage):
    """Storage whose hot-path reads raise, simulating SQLite lock/IO/corruption."""

    def sources_lookup(self, ip: str):
        raise RuntimeError("sqlite locked: sources_lookup")

    def mirror_response_lookup(self, mr_id: str):
        raise RuntimeError("sqlite locked: mirror_response_lookup")


@pytest.mark.asyncio
async def test_storage_read_failure_fail_opens_never_500():
    """
    sources_lookup / mirror_response_lookup exceptions must not abort the
    handler with 500. Traffic continues fail-open: forward upstream, or
    503 for unmatched requests if upstream is down.
    """
    storage = _FailingReadStorage()
    client, session = await _make_client(
        _config(upstream="http://127.0.0.1:59994"), storage
    )
    try:
        resp = await client.get("/api/status")
        assert resp.status != 500, (
            "storage read failure must not 500 the request path"
        )
        assert resp.status == 503
        body = await resp.text()
        assert body
    finally:
        await client.close()
        await session.close()


@pytest.mark.asyncio
async def test_storage_read_failure_still_forwards_when_upstream_up(mock_storage):
    """When storage reads fail but upstream is healthy, traffic still passes."""
    served: list[str] = []

    async def upstream_ok(request):
        served.append(request.path)
        return web.Response(text="from upstream")

    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", upstream_ok)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    try:
        storage = _FailingReadStorage()
        client, session = await _make_client(
            _config(upstream=f"http://127.0.0.1:{port}"), storage
        )
        try:
            resp = await client.get("/healthz")
            assert resp.status == 200
            assert await resp.text() == "from upstream"
            assert served == ["/healthz"]
        finally:
            await client.close()
            await session.close()
    finally:
        await runner.cleanup()


@pytest.mark.asyncio
async def test_mirror_lookup_failure_uses_default_mirror(stub_mirror):
    """
    A pattern that names a mirror_response_id must still return a mirror
    (never 500) when mirror_response_lookup raises.
    """
    storage = _FailingReadStorage()
    pat = _wp_admin_pattern()
    pat["mirror_response_id"] = "mr-missing"
    storage.patterns = [pat]
    client, session = await _make_client(_config(), storage)
    try:
        resp = await client.get("/wp-admin/login.php")
        assert resp.status != 500
        assert resp.status == 200
        assert "mirrored" in await resp.text()
    finally:
        await client.close()
        await session.close()


# ---------------------------------------------------------------------------
# Upstream timeouts + concurrency cap
# ---------------------------------------------------------------------------

async def _spin_upstream(handler) -> tuple[web.AppRunner, int]:
    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", handler)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    return runner, port


@pytest.mark.asyncio
async def test_listener_does_not_replay_upstream_cookies(tmp_path, monkeypatch):
    seen = []

    async def echo(request):
        seen.append(request.headers.get("Cookie"))
        response = web.Response(text="ok")
        if len(seen) == 1:
            response.set_cookie("session", "first")
        return response

    runner, port = await _spin_upstream(echo)
    # Cookie jars ignore numeric hosts by default. Use a local hostname.
    cfg = dict(_config(f"http://localhost:{port}"), listen_address="127.0.0.1:0",
               storage_path=str(tmp_path / "proxy.db"))
    ready = asyncio.get_running_loop().create_future()
    start = web.TCPSite.start

    async def started(site):
        await start(site)
        ready.set_result(site._server.sockets[0].getsockname()[1])

    monkeypatch.setattr(web.TCPSite, "start", started)
    task = asyncio.create_task(cap_mod.start_capture_loop(cfg))
    try:
        url = f"http://127.0.0.1:{await asyncio.wait_for(ready, 5)}/"
        for i, headers in enumerate(({}, {}, {"Cookie": "session=third"})):
            async with aiohttp.ClientSession() as client:
                async with client.get(url, headers=headers) as reply:
                    assert await reply.text() == "ok"
                    if i == 0:
                        assert reply.cookies["session"].value == "first"
        assert seen == [None, None, "session=third"]
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        await runner.cleanup()


@pytest.mark.asyncio
async def test_upstream_timeout_returns_503(mock_storage, caplog):
    """Hung upstream must not pin the worker or appear healthy."""

    async def slow(request):
        await asyncio.sleep(10)
        return web.Response(text="too late")

    runner, port = await _spin_upstream(slow)
    try:
        cfg = _config(upstream=f"http://127.0.0.1:{port}")
        cfg["upstream_timeout_total"] = 0.2
        cfg["upstream_timeout_connect"] = 0.2
        cfg["upstream_timeout_sock_read"] = 0.2
        client, session = await _make_client(cfg, mock_storage)
        try:
            t0 = time.monotonic()
            resp = await client.get("/slow")
            elapsed = time.monotonic() - t0
            assert elapsed < 2.0, f"upstream timeout did not fire, elapsed={elapsed:.2f}s"
            assert resp.status != 500
            assert resp.status == 503
            assert "too late" not in await resp.text()
            assert "upstream timed out" in caplog.text
            assert any(r.levelno == logging.WARNING for r in caplog.records)
        finally:
            await client.close()
            await session.close()
    finally:
        await runner.cleanup()


@pytest.mark.asyncio
async def test_upstream_concurrency_cap_serializes_in_flight(mock_storage):
    """upstream_max_concurrency=1 must keep at most one upstream request in flight."""
    release = asyncio.Event()
    in_flight = 0
    max_seen = 0
    lock = asyncio.Lock()

    async def hold(request):
        nonlocal in_flight, max_seen
        async with lock:
            in_flight += 1
            max_seen = max(max_seen, in_flight)
        try:
            await asyncio.wait_for(release.wait(), timeout=3)
        except asyncio.TimeoutError:
            pass
        async with lock:
            in_flight -= 1
        return web.Response(text="ok")

    runner, port = await _spin_upstream(hold)
    try:
        cfg = _config(upstream=f"http://127.0.0.1:{port}")
        cfg["upstream_max_concurrency"] = 1
        cfg["upstream_timeout_total"] = 5.0
        client, session = await _make_client(cfg, mock_storage)
        try:
            t1 = asyncio.create_task(client.get("/a"))
            t2 = asyncio.create_task(client.get("/b"))
            await asyncio.sleep(0.3)
            assert max_seen <= 1, f"concurrency cap leaked; max in-flight={max_seen}"
            release.set()
            r1, r2 = await asyncio.gather(t1, t2)
            assert r1.status == 200
            assert r2.status == 200
            assert await r1.text() == "ok"
            assert await r2.text() == "ok"
        finally:
            await client.close()
            await session.close()
    finally:
        await runner.cleanup()


@pytest.mark.asyncio
async def test_upstream_body_over_cap_returns_503(mock_storage, caplog):
    """Oversized upstream bodies are not fully buffered; request fail-opens."""

    async def fat(request):
        return web.Response(body=b"X" * 2048)

    runner, port = await _spin_upstream(fat)
    try:
        cfg = _config(upstream=f"http://127.0.0.1:{port}")
        cfg["upstream_max_body_bytes"] = 64
        client, session = await _make_client(cfg, mock_storage)
        try:
            resp = await client.get("/fat")
            assert resp.status != 500
            body = await resp.text()
            assert "X" * 64 not in body
            assert "upstream response exceeded body cap" in caplog.text
            assert resp.status == 503
        finally:
            await client.close()
            await session.close()
    finally:
        await runner.cleanup()


@pytest.mark.asyncio
async def test_clean_requests_reach_upstream_and_reports_count_them(tmp_path):
    from netward.report import build_report, render
    import sqlite3
    served = []
    async def upstream_ok(request):
        served.append(request.path)
        return web.Response(text="upstream response")
    db = tmp_path / "routing.db"
    storage = Storage(db)
    runner, port = await _spin_upstream(upstream_ok)
    client, session = await _make_client(_config(f"http://127.0.0.1:{port}"), storage)
    try:
        for path in ("/", "/healthz", "/api/status"):
            response = await client.get(path)
            assert await response.text() == "upstream response"
        for _ in range(100):
            report = build_report(str(db))
            if report["verdict"]["rows_in_window"] == 3:
                break
            await asyncio.sleep(0.01)
        assert served == ["/", "/healthz", "/api/status"]
        assert report["verdict"]["clean_events"] == 3
        with sqlite3.connect(db) as conn:
            assert conn.execute("SELECT classification, upstream_passed, mirror_fired FROM probes").fetchall() == [("legit", 1, 0)] * 3
        for fmt in ("text", "md"):
            assert "Clean pass-through events: 3" in render(report, fmt)
    finally:
        await client.app[_ALERT_DISPATCHER_KEY].close()
        await client.close()
        await session.close()
        await runner.cleanup()
        storage.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("path,mirrored", [
    ("/wp-admin", True), ("/wp-admin/", True),
    ("/wp-admin/login.php", True), ("/WP-ADMIN/css/login.css?ver=1", True),
    ("/wp-login.php?next=home", True), ("/wp-administer", False),
    ("/wp-admin-backup", False), ("/wp-login.php.bak", False),
])
async def test_bundled_wordpress_subpaths_route_without_prefix_overmatch(path, mirrored, mock_storage):
    import json
    from netward.bootstrap import _VENDOR_DATA_PATH
    bundle = json.loads(_VENDOR_DATA_PATH.read_text())
    pattern = next(p for p in bundle["patterns"] if p["id"] == "wordpress_admin_probe")
    mock_storage.patterns = [pattern]
    mock_storage.mirror_responses = {m["id"]: m for m in bundle["mirror_responses"]}
    served = []
    async def upstream_ok(request):
        served.append(request.path)
        return web.Response(text="upstream response")
    runner, port = await _spin_upstream(upstream_ok)
    client, session = await _make_client(_config(f"http://127.0.0.1:{port}"), mock_storage)
    try:
        response = await client.get(path)
        body = await response.text()
        assert (body != "upstream response") == mirrored
        assert bool(served) == (not mirrored)
    finally:
        await client.app[_ALERT_DISPATCHER_KEY].close()
        await client.close()
        await session.close()
        await runner.cleanup()


@pytest.mark.asyncio
async def test_cold_storage_failure_uses_vendor_patterns_and_stable_source_ids(monkeypatch, caplog):
    from netward.storage import UnavailableStorage
    seen = []
    select = cap_mod._select_default_mirror
    def record(source_id, path):
        seen.append(source_id)
        return select(source_id, path)
    monkeypatch.setattr(cap_mod, "_select_default_mirror", record)
    client, session = await _make_client(_config(), UnavailableStorage())
    try:
        for _ in range(3):
            response = await client.get("/.env")
            body = await response.text()
            assert response.status == 200
            assert "APP_ENV=production" in body
        assert len(set(seen)) == 1
        await asyncio.sleep(0.05)
        messages = [rec.getMessage() for rec in caplog.records]
        for operation in ("pattern read", "source lookup", "source write", "mirror lookup", "probe log"):
            assert sum("storage " + operation + " failed" in msg for msg in messages) == 1
        assert "Task exception was never retrieved" not in caplog.text
    finally:
        await client.app[_ALERT_DISPATCHER_KEY].close()
        await client.close()
        await session.close()


@pytest.mark.asyncio
async def test_failed_refresh_preserves_known_empty_pattern_set(mock_storage, monkeypatch):
    # A successful empty DB read means all patterns may intentionally be disabled.
    client, session = await _make_client(_config(), mock_storage)
    try:
        response = await client.get("/.env")
        await response.read()
        def broken():
            raise RuntimeError("private storage detail")
        monkeypatch.setattr(mock_storage, "patterns_active", broken)
        monkeypatch.setattr(cap_mod, "_PATTERN_CACHE_TTL", -1)
        response = await client.get("/.env")
        await response.read()
        for _ in range(50):
            if len(mock_storage.probes) == 2:
                break
            await asyncio.sleep(0.01)
        assert all(p["pattern_id"] is None for p in mock_storage.probes)
    finally:
        await client.app[_ALERT_DISPATCHER_KEY].close()
        await client.close()
        await session.close()


@pytest.mark.asyncio
async def test_probe_log_failure_is_retrieved_and_warning_is_throttled(mock_storage, caplog):
    def broken(_probe):
        raise RuntimeError("sensitive-db-location-and-token")
    mock_storage.probes_log = broken
    cap_mod._fire_and_forget(mock_storage, {})
    cap_mod._fire_and_forget(mock_storage, {})
    await asyncio.sleep(0.05)
    assert caplog.text.count("storage probe log failed") == 1
    assert "sensitive-db-location-and-token" not in caplog.text
    assert "Task exception was never retrieved" not in caplog.text
