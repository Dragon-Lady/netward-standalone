"""Standalone HTTP decoys. This listener has no proxy or outbound client."""

from __future__ import annotations

import asyncio
import inspect
import ipaddress
import logging
import re
import time
import uuid
from collections import OrderedDict, deque
from datetime import datetime, timezone
from functools import partial
from urllib.parse import unquote_plus

from aiohttp import HttpVersion11, web
from aiohttp.web_protocol import RequestHandler

from netward import bootstrap, classify, mirror, operator_layer
from netward.honeypot_log import LocalEvents, clean, source_id

BODY_LIMIT = 64 * 1024
DECLARED_LIMIT = 1024 * 1024
MAX_ACTIVE = 32
SECONDS = 5
PER_SOURCE = 60
GLOBAL = 600
MAX_SOURCES = 1024
GENERIC = b"<!doctype html><title>Welcome</title><h1>It works</h1>"
_LOG = logging.getLogger(__name__)


def _fixed(status, body=b"", **headers):
    return web.Response(status=status, body=body, headers={"Server": "nginx", **headers})


class Admission:
    """Bound both the accepted traffic and the history of refused attempts."""

    def __init__(self):
        self.sources = OrderedDict()
        self.admitted = deque()
        self.active = 0

    def check(self, ip, now):
        cutoff = now - classify.FLOOD_WINDOW_SECS
        window = self.sources.pop(ip, None)
        if window is None:
            if len(self.sources) >= MAX_SOURCES:
                self.sources.popitem(last=False)
            window = deque(maxlen=max(PER_SOURCE, classify.FLOOD_THRESHOLD))
        self.sources[ip] = window
        for times in (window, self.admitted):
            while times and times[0] <= cutoff:
                times.popleft()
        flood = len(window) == classify.FLOOD_THRESHOLD - 1
        allowed = (len(window) < PER_SOURCE and len(self.admitted) < GLOBAL
                   and self.active < MAX_ACTIVE)
        window.append(now)
        if allowed:
            self.admitted.append(now)
        return allowed, flood


_BOUNDARY = re.compile(r'(?:^|;)\s*boundary="?([A-Za-z0-9_+./:=?-]{1,70})"?(?=;|$)', re.I)
_FIELD = re.compile(br'(?im)^content-disposition:[ \t]*form-data;[ \t]*name="([^"\r\n]*)"')


def _names(content_type, data):
    """Read only explicit form keys. Ignore ambiguous or incomplete fields."""
    names = []
    mime = content_type.partition(";")[0].strip().lower()
    if mime == "application/x-www-form-urlencoded":
        for pair in data.split(b"&", 10)[:10]:
            key, sep, _ = pair.partition(b"=")
            if sep:
                names.append(unquote_plus(key.decode("utf-8", "replace")))
    elif mime == "multipart/form-data" and (match := _BOUNDARY.search(content_type)):
        marker = b"\r\n--" + match[1].encode()
        for part in (b"\r\n" + data).split(marker, 11)[1:11]:
            if part.startswith(b"--"):
                break
            headers, sep, _ = part.partition(b"\r\n\r\n")
            if sep and part.startswith(b"\r\n") and (field := _FIELD.search(headers)):
                names.append(field[1].decode("utf-8", "replace"))
    return [clean(name, 64) for name in names]


async def _consume(request, event):
    if request.version == HttpVersion11 and request.headers.get("Expect", "").lower() == "100-continue":
        await request.writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
        request.writer.output_size = 0
    data = bytearray()
    while event["body_bytes_read"] < BODY_LIMIT:
        piece = await request.content.read(min(8192, BODY_LIMIT - event["body_bytes_read"]))
        if not piece:
            break
        event["body_bytes_read"] += len(piece)
        if request.method == "POST" and "Content-Encoding" not in request.headers:
            data.extend(piece)
    event["body_truncated"] = not request.content.at_eof()
    if data:
        event["form_field_names"] = _names(request.headers.get("Content-Type", ""), bytes(data))


class Rules:
    """Refresh complete snapshots away from the event loop. Keep intentional disables."""

    def __init__(self, storage):
        self.storage = storage
        self.snapshot = None

    def _read(self):
        try:
            patterns = self.storage.patterns_active()
        except Exception:
            if self.snapshot is not None:
                return self.snapshot
            bundle = bootstrap.load_vendor_data()
            return bundle["patterns"], {m["id"]: m for m in bundle["mirror_responses"]}

        ids = {p.get("mirror_response_id") for p in patterns}
        try:
            return patterns, {i: self.storage.mirror_response_lookup(i) for i in ids if i}
        except Exception:
            # A failed mirror lookup must never re-enable a disabled rule.
            return patterns, self.snapshot[1] if self.snapshot else {}

    async def refresh(self, stop):
        while not stop.is_set():
            try:
                await asyncio.wait_for(stop.wait(), 5)
            except asyncio.TimeoutError:
                self.snapshot = await asyncio.to_thread(self._read)

    def answer(self, request, event):
        patterns, mirrors = self.snapshot
        now = time.time()
        # A scanner retains its User-Agent across a redirect.
        landing = request.path in mirror._HONEYPOT_REDIRECTS
        active = [p for p in patterns
                  if (p.get("expires_at") is None or p["expires_at"] > now)
                  and not (landing and p["id"] == "scanner_ua_probe")]
        probe = {
            "id": str(uuid.uuid4()), "timestamp": now, "source_id": source_id(event["source_ip"]),
            "classification": "unknown", "pattern_id": None, "response_id": None,
            "mirror_fired": False, "upstream_passed": False,
            "request": {"method": request.method, "path": request.path, "headers": dict(request.headers)},
        }
        result = classify.classify(probe, {"patterns": active, "rate_window": []})
        probe = result["probe"]
        # Only the reduced metadata can cross the asynchronous logging boundary.
        probe["upstream_passed"] = False
        probe["request"] = {
            "method": event["method"], "path": event["path"],
            "headers": {k: clean(request.headers[k], 256)
                        for k in ("User-Agent", "Content-Type", "Content-Length")
                        if k in request.headers},
            "query_string": "", "body_snippet": None, "body_size": event["body_bytes_read"],
            "user_agent": event["user_agent"],
        }
        if not result["fire_mirror"]:
            event["outcome"] = "unmatched"
            return _fixed(200, GENERIC, **{"Content-Type": "text/html"}), probe, "info"

        definition = mirrors.get(result["mirror_response_id"])
        if definition is None:
            raise ValueError("missing mirror")
        rendered = mirror.fire_mirror(dict(probe, request={}), definition)
        body = rendered["body"].encode()
        if len(body) > BODY_LIMIT:
            raise ValueError("oversized mirror")
        response = web.Response(status=rendered["status"], headers=rendered["headers"], body=body)
        pattern = next(p for p in active if p["id"] == probe["pattern_id"])
        event.update(outcome="matched", pattern_id=clean(pattern["id"], 128))
        return response, probe, pattern.get("severity", "warn")


class Listener:
    def __init__(self, rules, events):
        self.admission = Admission()
        self.rules = rules
        self.events = events

    async def __call__(self, request):
        ip = clean(request.remote or "0.0.0.0", 64)
        event = {
            "ts": datetime.now(timezone.utc).isoformat(), "source_ip": ip,
            "method": clean(request.method, 32), "path": clean(request.path, 512),
            "query_present": "?" in request.raw_path,
            "user_agent": clean(request.headers.get("User-Agent", ""), 256),
            "body_bytes_read": 0, "body_truncated": not request.content.at_eof(),
            "pattern_id": None, "outcome": "error",
        }
        if request.method == "POST":
            event["form_field_names"] = []
        allowed, flood = self.admission.check(ip, time.monotonic())
        probe, severity = None, "warn"
        response = _fixed(503, b"Service unavailable")
        if allowed:
            self.admission.active += 1
        try:
            if not allowed:
                event["outcome"] = "rate_limited"
                response = _fixed(429)
            elif len(request.rel_url.raw_path) > 2048 or len(request.path) > 2048:
                event["outcome"] = "uri_too_long"
                response = _fixed(414)
            elif request.method not in ("GET", "HEAD", "POST"):
                event["outcome"] = "method_not_allowed"
                response = _fixed(405, Allow="GET, HEAD, POST")
            elif (request.content_length or 0) > DECLARED_LIMIT:
                # Streaming reads do not apply Request.read's client_max_size check.
                event["outcome"] = "too_large"
                response = _fixed(413)
            else:
                await asyncio.wait_for(_consume(request, event), SECONDS)
                response, probe, severity = self.rules.answer(request, event)
        except Exception:
            # Do not put parser diagnostics or request data in a response or traceback.
            event["outcome"] = "error"
        finally:
            if allowed:
                self.admission.active -= 1
            response.force_close()
            event["status"] = response.status
            self.events.submit(event, probe, severity, flood)
        return response


class _Protocol(RequestHandler):
    """One request per connection, including a deadline for incomplete headers."""

    def connection_made(self, transport):
        self.deadline = asyncio.get_running_loop().call_later(SECONDS, transport.abort)
        super().connection_made(transport)

    def connection_lost(self, exc):
        self.deadline.cancel()
        super().connection_lost(exc)

    def handle_error(self, request, status=500, exc=None, message=None):
        # The default parser response and exception log can include raw bytes.
        response = _fixed(status)
        response.force_close()
        return response


class _Server(web.Server):
    def __call__(self):
        return _Protocol(self, loop=asyncio.get_running_loop(), access_log=None,
                         auto_decompress=False, lingering_time=0, read_bufsize=16384,
                         max_line_size=8190, max_field_size=8190, max_headers=128)


async def serve_honeypot(config, storage):
    if "max_headers" not in inspect.signature(RequestHandler).parameters:
        raise RuntimeError("Upgrade aiohttp for honeypot header limits")
    host, port = operator_layer.honeypot_address(config)
    if not ipaddress.ip_address(host).is_loopback:
        _LOG.warning("Honeypot exposed on a non-loopback address")
    rules = Rules(storage)
    rules.snapshot = rules._read()
    events = LocalEvents(config, storage)
    stop = asyncio.Event()
    refresh = asyncio.create_task(rules.refresh(stop))
    server = _Server(Listener(rules, events), handler_cancellation=True,
                     request_factory=partial(web.Request, client_max_size=DECLARED_LIMIT,
                                             loop=asyncio.get_running_loop()))
    runner = web.ServerRunner(server, shutdown_timeout=SECONDS)
    try:
        await runner.setup()
        await web.TCPSite(runner, host, port).start()
        await asyncio.Event().wait()
    finally:
        stop.set()
        try:
            await runner.cleanup()
        finally:
            await refresh
            await events.close()
