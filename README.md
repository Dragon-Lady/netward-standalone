# Net Ward

**A user-space deception layer that turns DDoS and bot abuse into wasted effort.**

[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![Status](https://img.shields.io/badge/status-alpha-orange.svg)](CHANGELOG.md)

Net Ward can [serve standalone decoys](#honeypot-mode). In its default mode it sits in front of your HTTP service as a reverse proxy. Real traffic passes through untouched. Known probes and floods get harmless **mirror responses** that burn bot effort and never reach your app — no kernel hooks, no payloads, no retaliation, **fail-open by design**.

### Why Net Ward

- **Deflects, doesn't fight back.** Bots waste time on convincing-but-harmless mirrors; your upstream never sees the request.
- **Fail-open proxy.** No kernel modules, no packet tampering. If classification or rendering fails, traffic passes through to upstream. Unmatched requests receive 503 when upstream cannot serve them. Storage failures use readable, cached, or bundled patterns while keeping the listener available.
- **Drops in anywhere.** One Python process in front of any HTTP service. Point your load balancer at it and go.
- **Honest by design.** No telemetry, no harvested credentials, operator owns every byte of local data. Apache-2.0.

> **Built and maintained by Dragon Lady** — [github.com/Dragon-Lady](https://github.com/Dragon-Lady) · X: [@answerislove2](https://x.com/answerislove2)
> Independent security researcher tracking live supply-chain and bot-abuse campaigns in the wild.

**Website:** [dragon-lady.github.io/netward-standalone](https://dragon-lady.github.io/netward-standalone/)

**Version 0.6.1** keeps [honeypot reports](#honeypot-mode) local and
isolates visitor cookies in the proxy.
Existing configurations still run as reverse proxies. Before upgrading,
stop the listener and back up its database. Check that each listener has
its own database and restart each in its original mode. Startup refreshes bundled
definitions while preserving rule settings and match history.

---

## Quick Start

```bash
python -m pip install --upgrade "netward>=0.6.1"
# Create config.json in a directory owned by your user (not directly in /tmp).
cat > config.json <<'JSON'
{
  "node_id": "netward-local",
  "upstream_target": "http://127.0.0.1:9000",
  "listen_address": "127.0.0.1:8080",
  "storage_path": "netward.db"
}
JSON
# Edit upstream_target to point at your running app before starting.
python -m netward --config config.json
```

Version 0.6.1 or newer is the recommended baseline for new installations and
upgrades. Older releases remain available for reproducibility; new deployments
should use the current release.

Or from source:

```bash
git clone https://github.com/Dragon-Lady/netward-standalone
cd netward-standalone
pip install -e .
```

Net Ward listens on `listen_address` and forwards clean traffic to `upstream_target`.

---

## Honeypot mode

Run a standalone HTTP listener with local decoys and no upstream service.
The default proxy still requires a real service. A proxy outage never switches modes.

Install the package with `python -m pip install --upgrade "netward>=0.6.1"`.
Use a private, writable directory and a separate database for each listener.

```bash
cat > honeypot.json <<'JSON'
{
  "mode": "honeypot",
  "node_id": "netward-honeypot",
  "listen_address": "127.0.0.1:8080",
  "storage_path": "netward-honeypot.db",
  "honeypot_log_path": "netward-honeypot.jsonl",
  "honeypot_log_max_bytes": 52428800,
  "alert_channels": ["stdout"]
}
JSON
netward --config honeypot.json
```

Alternatively, copy the example bundled with the package into a new directory.

```bash
python -c "from importlib import resources as r; from pathlib import Path; Path('honeypot.json').write_bytes(r.files('netward').joinpath('data/example_honeypot_config.json').read_bytes())"
netward --config honeypot.json
```

In a second terminal in that directory, check a local decoy and its records.
Writes happen in the background, so a record may appear shortly after the response.

```bash
curl -i http://127.0.0.1:8080/.env
tail netward-honeypot.jsonl
netward-cli --db netward-honeypot.db report
```

### Choosing the listener

- Set `mode` to `honeypot`, or supply `--honeypot` when the config omits
  `mode`. An explicit `proxy` conflicts with that flag. Remove `upstream_target`
  entirely. Omit `listen_address` to use `127.0.0.1:8080`.
- Use a numeric IP and port, such as `[::1]:8080`. The listener maps
  `localhost` to IPv4 loopback. Binding elsewhere requires a deliberate
  `--expose` or `"honeypot_expose": true` and prints a warning. The flags
  can be combined as `netward --config honeypot.json --honeypot --expose`.
  The address still comes from the config.
- Keep mesh off and use only stdout for alerts. An empty channel list also
  selects stdout. Pattern matches and flood starts generate local alerts,
  deduplicated in SQLite when available. The listener creates no upstream client.
  Reports from a honeypot database stay local even with a proxy config.
  A honeypot config also disables delivery for any database.

### Responses and bounds

| Request | Result |
|---|---|
| Enabled pattern | Existing local mirror with its configured status |
| Unrecognized path | Same small 200 page on every path, which may make this listener recognizable |
| HEAD | GET routing and headers, empty body |
| POST | Same routing as GET. Submitting a decoy login displays the form again |
| Other methods reaching the handler | 405 with `Allow: GET, HEAD, POST` |
| Rule or rendering failure | Static 503 |
| Raw or decoded path over 2,048 characters | 414 |
| Declared body over 1 MiB | 413 before reading the body |
| Admission limit reached | 429 |

The scanner redirect ends locally at `/wp-admin/`, `/admin/login`,
`/account/verify`, `/session/continue` or `/portal/status`. The landing page
skips the scanner redirect rule so the same User-Agent can finish the visit.
In proxy mode the last three paths still reach the application for ordinary
clients when no rule matches.

The 2,048-character limit applies independently to the encoded and decoded
paths, excluding the query. The listener sets aiohttp's `client_max_size` to
1 MiB (1,048,576 bytes) and checks Content-Length separately because it
streams the body. It reads up to 64 KiB without decompressing it. A longer
stream, including chunked input without a declared length, receives the usual
response with a truncation flag in the log. Response bodies are capped at
64 KiB. Each connection serves one request with a five-second deadline that
includes incomplete headers. A timeout or disconnect can close the connection
before a response arrives.

There are 32 active handler slots, a ten-second window of 60 attempts per peer
and 600 admissions overall, and a history of up to 1,024 peers. These are
starting limits, not a capacity guarantee. The HTTP parser uses 8,190-byte
line and field limits and a 128-header limit. With aiohttp 3.14.5, parser
rejections return 400 before the event log sees the request. The handler
itself enforces and logs 413. Upgrade aiohttp if it lacks the header limit.

### What stays on disk

The JSONL file defaults to `netward-honeypot.jsonl` beside the database.
Explicit relative paths start in the process working directory. Use a private
directory. POSIX files use mode 0600. The log directory must never be
world-writable, even with the separate `--allow-permissive-db` override.
Rotation keeps three previous files (`.1` through `.3`). Each file defaults to
50 MiB. Set `honeypot_log_max_bytes` large enough for a complete event.

Each handled request queues a UTC time, peer IP, method, cleaned path (512
characters), query presence, User-Agent (256 characters), outcome, rule ID,
status, bytes read and truncation flag. POST records can also include up to
ten form keys of 64 characters each. The peer comes from the connection.
Forwarded addresses are ignored. The 512-entry queue drops excess events
instead of waiting on disk. The next successful entry counts missed records
in `dropped_logs_since_last`. Log errors produce at most one warning per minute.

SQLite stores classified visits with the path, method, byte count and only
User-Agent, Content-Type and Content-Length headers. Unmatched visits leave
the probe counter unchanged. The listener discards body values, uploads,
cookies, authorization headers and query text. Paths, form names, IPs and
User-Agents may themselves contain sensitive data. Restrict access and set
a retention policy. Database failures fall back to read-only rules or bundled
defaults. The JSONL writer can still run without a writable database.

### Docker

Clone the repository for its Dockerfile. From the checkout, create the example
config above. In a separate copy named `container.json`, set `listen_address`
to `0.0.0.0:8080` and add `"honeypot_expose": true`. Docker needs that internal
bind. Publish only on the host loopback interface. This example mounts a
persistent directory writable by the image's service account.

```bash
docker build -t netward:local .
mkdir -m 700 state
sudo chown "$(docker run --rm --entrypoint id netward:local -u)" state
docker run --rm -p 127.0.0.1:8080:8080 \
  -v "$PWD/container.json:/etc/netward/config.json:ro" \
  -v "$PWD/state:/state" -w /state netward:local
```

### systemd

Create a dedicated unprivileged `netward` account and install the package in
`/opt/netward` as a virtual environment. Give the account read access to
`/etc/netward/honeypot.json`. Relative log and database paths use the state directory.

```ini
[Unit]
Description=Standalone HTTP decoys

[Service]
User=netward
StateDirectory=netward
StateDirectoryMode=0700
WorkingDirectory=/var/lib/netward
UMask=0077
ExecStart=/opt/netward/bin/netward --config /etc/netward/honeypot.json
NoNewPrivileges=yes
ProtectSystem=strict
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

---

## Configuration

The following settings describe proxy mode.

For a PyPI installation, use the minimal `config.json` above. The full
`example_config.json` is a repository file, not an installed wheel resource.
From a source checkout, copy it and edit the upstream target:

```bash
cp example_config.json config.json
```

Point `upstream_target` at a real HTTP service before you start Net Ward. If
the upstream is unreachable, unmatched requests return 503 Service Unavailable.
Matched probes continue to receive their configured decoys.
The proxy forwards the visitor's Cookie header and returns upstream cookies
without saving a cookie jar shared across visitors.

Required fields:

| Field | Meaning |
|-------|---------|
| `node_id` | Stable name for this Net Ward instance |
| `upstream_target` | HTTP service being protected |
| `listen_address` | Host and port Net Ward binds |

Optional fields control mirror intensity, local storage, mesh placeholders, alert channels, upstream timeouts, and probe-log retention. A pattern match or the start of a request flood records an alert in SQLite. Alerts are deduplicated by kind, source, and pattern for five minutes. An empty `alert_channels` list sends to stdout; select any combination of `stdout`, `email`, `slack`, and `ntfy` for explicit delivery. Outbound delivery runs in the background and retries failed channels. Recent undelivered alerts are retried on startup.

Email requires `alert_email`, `alert_smtp_host`, and `alert_smtp_from`. Set `alert_smtp_port` and `alert_smtp_security` (`starttls`, `ssl`, or `none`); `none` is permitted only for a loopback SMTP server. If authentication is needed, set `alert_smtp_username` and `alert_smtp_password_env` to the name of an environment variable containing the password. Slack requires `alert_slack_webhook`. ntfy requires `alert_ntfy_topic` (a topic on ntfy.sh or a full self-hosted topic URL); for a protected topic, set `alert_ntfy_token_env` to the name of an environment variable containing its bearer token. HTTP destinations must use HTTPS except on loopback. `alert_timeout_secs` defaults to five seconds. Net Ward checks requested destinations at startup and stores successful delivery receipts in the alerts table. Alert messages contain the source IP, pattern ID, and classification; they do not include raw request bodies or headers.

| Optional field | Default | Meaning |
|----------------|---------|---------|
| `upstream_timeout_total` | `10` | Whole-request budget for the upstream call, in seconds |
| `upstream_timeout_connect` | `3` | Connect (DNS + TCP + TLS) timeout, in seconds |
| `upstream_timeout_sock_read` | `5` | Idle time between upstream socket reads, in seconds |
| `upstream_max_concurrency` | `64` | In-flight upstream requests |
| `upstream_max_body_bytes` | `8388608` | Max buffered upstream response body (8 MiB). Larger bodies on unmatched requests return 503 |
| `probe_retention_secs` | `604800` | Probe-log TTL (7 days) |
| `probe_max_rows` | `10000` | Max probe-log rows after purge-on-write |
| `alert_timeout_secs` | `5` | Per-channel timeout for outbound alert delivery, in seconds |

---

## Run

```bash
python -m netward --config config.json
```

Example topology:

| Component | Address |
|-----------|---------|
| Net Ward | `127.0.0.1:8080` |
| Upstream app | `http://127.0.0.1:9000` |
| Storage | `netward.db` |

Point your load balancer or web server at Net Ward. Keep the upstream app reachable only from the host or trusted network when possible.
Set `listen_address` to `0.0.0.0:<port>` only when you intentionally want Net Ward reachable beyond localhost.
On Linux/macOS, keep `storage_path` non-world-writable. Example: `chmod 600 netward.db`, or `chmod 644 netward.db` only if you intentionally need read access for monitoring.

### Resource Monitoring

Net Ward sustains its documented per-box capacity continuously, but Python runtime memory pools may retain working-set state after sustained heavy load. Operators running Net Ward under continuous heavy traffic should monitor process resource usage and restart the daemon periodically, for example weekly or when RSS exceeds 2x baseline. v0.5 will refine this guidance based on operator feedback and local test observations, not automatic telemetry.

---

## Verify

Clean request should reach upstream:

```bash
curl -i http://127.0.0.1:8080/
```

Known probe should be mirrored:

```bash
curl -i http://127.0.0.1:8080/wp-admin/
```

The WordPress probe returns a fake login page for `/wp-admin`, `/wp-admin/`
and its subpaths (such as `/wp-admin/login.php`), plus `/wp-login.php`.
Matching ignores case and does not include lookalikes such as `/wp-administer`.
When rendering succeeds, the upstream service does not receive the request.

**Before protecting a real admin panel:** disable `generic_admin_login_probe`
if your app uses `/admin` or `/admin/login`; disable `wordpress_admin_probe`
if it serves the WordPress admin paths. See [Operator Commands](#operator-commands).
A mirror-rendering error instead fails open to upstream and is logged at ERROR.

### When upstream is unavailable

Inspection failure and an unavailable upstream are different cases:

- **Fail-open:** classification or mirror-rendering failures allow forwarding
  to upstream. If a matched probe's mirror cannot render, that request also
  forwards to upstream; the rendering error is logged at ERROR. Storage-write
  failures must not prevent an otherwise successful response.
- **Unmatched requests:** if upstream is dead, times out, or sends a response
  over the configured body cap, Net Ward returns 503 with `Cache-Control:
  no-store` and `Retry-After: 30`. A classifier failure follows this same rule
  when forwarding fails. These responses are not counted as mirrors or clean
  pass-through events. Monitors can see the outage.
- **Matched probes:** the configured decoy continues to work during an outage.
  The default mirror is a fallback for a matched probe with no usable template.

There are five default variants, selected by a stable digest of the source ID
and path. The same source ID and path get the same variant; generated fields
inside the body can vary. When source lookup is unavailable, a deterministic
per-client fallback ID keeps repeated requests stable. Switching between an
older stored ID and the fallback ID can change the variant once.

| Status | Default response |
|--------|------------------|
| 200 | JSON status with an ID and timestamp |
| 429 | JSON rate-limit response with `Retry-After: 30` |
| 503 | HTML Service Unavailable page |
| 200 | JSON with `data: null` and `next: null` |
| 200 | Plain-text `OK` |

An unmatched `curl -i http://127.0.0.1:8080/healthz` returns 503 during an
upstream outage. The variants above apply only to matched-probe fallbacks.
Custom rules that match a health endpoint will still intercept it; keep monitor
paths out of such rules.
Default timeouts are 3 seconds to connect, 5 seconds between socket reads,
and 10 seconds total. Forwarding exceptions, timeouts, and body-cap fallbacks
are logged at WARNING without upstream URLs, request data, or exception messages.

### Database privacy and upgrades

Use a separate private directory for each listener. On POSIX, Net Ward creates
new databases with owner-only permissions (0600). SQLite uses the database
permissions for new WAL and shared-memory files. Existing files keep their
permissions. Review access to older databases and their sidecars while stopped.

The first writable listener start with 0.6.1 records the mode in SQLite.
**Check the configured path before that first start.** Older databases have
no mode history. Use the original listener mode and keep any mixed archive
offline. A different mode requires a separate database. Reports remain
readable locally even before the first restart. Only a database marked
`proxy` can send reports or replay pending alerts. Keep using 0.6.1 or later
for management commands, since older tools ignore the marker.

### When storage is unavailable

If writable SQLite startup fails, Net Ward logs a warning and still starts
serving. It first tries the existing database read-only, preserving readable
operator patterns and disables. When a checkpointed WAL database cannot be
read without creating sidecars, it uses a private read-only snapshot after
checking that the source stayed unchanged and has no WAL, shared-memory, or
rollback-journal files. A normal SQLite reader handles existing WAL files so
committed policy changes in the WAL are retained; the snapshot fallback never
ignores them. Snapshot policy stays fixed until restart. If neither read path
is available, the database is corrupt, or it has no patterns, it runs without
persistence using the bundled probe patterns and mirror bodies in memory.
The temporary snapshot is used only for reads and removed on clean shutdown,
including SIGTERM on platforms with event-loop signal support, and on listener
setup failures. It is not a replacement writable database. SIGKILL, power loss
and platforms without graceful signal support can leave the private directory.

At runtime, a failed pattern refresh preserves the last successfully read
pattern set, including an intentionally empty one. With no successful read,
bundled defaults cover the first request too. A failed vendor mirror lookup
can use its bundled body. Unmatched requests continue to the real app.

**Limits:** when both storage and its cached configuration are unavailable,
custom patterns and intentional disables cannot be recovered; bundled defaults
may mirror paths your real app uses. Reports, counters, durable alert queues,
and delivery receipts are not reliable without writable storage. Warnings name
the failing operation and exception class, never the private exception message,
and repeat at most once per minute per storage operation. Restore database
access and restart to leave a read-only/no-persistence startup mode. Malformed
configuration and the explicit world-writable-path security check still refuse
startup.

For testing, changing mode bits on an already-open Linux database may not stop
writes through existing descriptors. Use a fresh process with a read-only file
and directory, or inject an actual storage error in an isolated test. Do not
fault a production database to test this behavior.

### Happy-path example

With the example topology above, a healthy first run should look like this:

1. Start a small upstream service on `127.0.0.1:9000`.
2. Start Net Ward on `127.0.0.1:8080`.
3. Request `/` through Net Ward and confirm the upstream response comes back.
4. Request `/wp-admin/` through Net Ward and confirm a mirror response comes back instead.

Expected result: normal traffic reaches the upstream app, while the known probe
is handled by Net Ward's mirror layer. This is the simplest signal that the
proxy path, pattern match, and mirror response are all working.

---

## Operator Commands

Install or refresh the bundled vendor pattern set:

```bash
python -m netward.cli --db netward.db install-patterns
python -m netward.cli --db netward.db install-patterns --force
```

This development update refreshes vendor definitions automatically at startup.
Stop the proxy and back up the database before upgrading. Review new rule
families before restarting: new default rules become active, while optional
rules start disabled. Existing enables, disables, creation timestamps and match
history survive both normal and forced refresh, even if all existing vendor
rules are disabled. Expiry cleanup retains disabled vendor policy records.

Vendor-owned matching fields and decoy content are refreshed. Put custom rules
under separate operator-origin IDs. Non-vendor rules and existing mirrors they
reference are preserved. A refresh either completes as one transaction or rolls
back; malformed packs cannot partly install. Restart after an offline CLI
refresh so the proxy immediately uses the updated definitions.

These guarantees apply to this update. In 0.4.14 and earlier, a package upgrade
does not refresh definitions and `install-patterns --force` can reset disables
and match history.

### Additional probe coverage

The default pack adds PHP diagnostic files, named environment files,
service-account credentials, private credential files, repository metadata,
infrastructure state, diagnostic logs and source backups. Repeated slashes are
collapsed only for matching. Forwarded paths and query strings retain their
original encoding. Classification also resolves `.` and `..` path segments and
removes final-segment padding (trailing dots, NULs and whitespace), `;...` path
parameters and a case-insensitive `::$data` suffix. This changes only the matching
copy, including for encoded forms already decoded by the HTTP server. It does not
decode a second time or strip suffixes from intermediate directory names. Generic
application pages are not added to the defaults.

The following rules are installed **disabled** because real sites may serve
these paths. Enable only families that your application does not use:

| Optional rule | Content it can intercept |
|---------------|--------------------------|
| `short_php_diagnostic_probe` | Short PHP names such as test or information pages |
| `framework_diagnostic_route_probe` | Framework diagnostics and server status routes |
| `deployment_file_probe` | Deployment and automation configuration downloads |
| `runtime_configuration_file_probe` | Public runtime configuration and generic JSON key files |
| `database_download_probe` | Named SQL downloads |
| `archive_download_probe` | Named site archive downloads |
| `cms_manifest_probe` | CMS manifests and development-library paths |

For example, after reviewing your routes:

```bash
python -m netward.cli --db netward.db enable-pattern framework_diagnostic_route_probe
```

Refresh preserves this enable until you explicitly disable the rule again.

**Rollback after a definition refresh:** if returning to 0.4.13 or earlier,
stop the proxy and restore the pre-refresh database backup along with the older
package before restarting. Those versions do not support the new
`fake_aws_access_key_id` generator. A package-only downgrade leaves the refreshed
AWS mirror unable to render.

List active patterns:

```bash
python -m netward.cli --db netward.db list-patterns
```

Read a probe report without writing the database. The report is aggregate
counts: which probe families fired, which request-path totals those families
hit, and how many sources were involved. It does not print raw IP addresses
or geography. With a proxy database and proxy configuration,
`--send` delivers that same digest — path counts included,
never raw IPs. Output files are owner-only (`0600`).

```bash
python -m netward.cli --db netward.db report
python -m netward.cli --db netward.db report --since 7d --format md --output report.md
python -m netward.cli --db netward.db report --format html --output report.html
python -m netward.cli --db netward.db report --family wordpress --top 10
python -m netward.cli --db netward.db report --send --config config.json
```

“Clean pass-through events” counts unmatched, non-flood requests that received
an upstream response, including older rows labeled `unknown`. It describes
routing, not a guarantee that the traffic is safe. Unavailable-upstream responses and matched
probes forwarded after rendering errors do not count as clean pass-throughs.

The stored probe log is capped at 7 days or 10,000 rows. A report describes
that window and says so. Suggested tighter patterns are printed for review
and are not installed.

Disable or re-enable a pattern:

```bash
python -m netward.cli --db netward.db disable-pattern wordpress_admin_probe
python -m netward.cli --db netward.db enable-pattern wordpress_admin_probe
```

If your upstream exposes a real admin panel at `/admin`, disable
`generic_admin_login_probe` or replace it with a tighter operator pattern before
putting Net Ward in front of that service:

```bash
python -m netward.cli --db netward.db disable-pattern generic_admin_login_probe
```

---

## Optional Patterns

Some vendor patterns are shipped but **disabled by default** because they can
break legitimate traffic if your upstream uses the same protocol feature the
pattern targets.

### `basic_auth_probe`

Catches brute-force credential stuffing via `Authorization: Basic <base64>`.

**Safe to enable only when:** your upstream does not use HTTP Basic Auth at all.
If your upstream accepts Basic Auth credentials from real users, enabling this
pattern traps those users in an infinite 401 loop — Net Ward returns a fake
challenge, the browser re-prompts, the cycle repeats.

Enable:

```bash
netward-cli --db netward.db enable-pattern basic_auth_probe
```

Disable again:

```bash
netward-cli --db netward.db disable-pattern basic_auth_probe
```

To verify it is working once enabled:

```bash
curl -i -H "Authorization: Basic dXNlcjpwYXNz" http://127.0.0.1:8080/api/admin
```

Should return `401` with `WWW-Authenticate: Basic realm="Restricted"`. The
upstream should not receive the request.

---

## Safety Model

These fail-open rules apply to the reverse proxy. The standalone listener has no forwarding path.

- No kernel hooks
- No packet tampering outside normal HTTP responses
- No hostile payloads
- No retaliation
- No phone-home and no maintainer telemetry
- If classification or mirror rendering fails, traffic is forwarded to upstream. Unmatched requests receive 503 if forwarding cannot complete; matched probes retain their decoy fallback. Storage failures keep serving with readable, cached, or bundled patterns as described above; recording a request must not block its response.
- Fail-closed (drop traffic when Net Ward cannot classify or store) is **not** implemented.

The mirror layer is meant to deflect automated abuse, not attack it back.

Login values are not a collected product. Sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, and similar) and password-like body or query keys are redacted before a probe is written to the local database. Residual risk remains: other headers, unstructured bodies, and values that do not use those key names can still be stored locally under the operator's control. Do not treat the probe log as a credential vault, and do not send real secrets in public reports.

---

## Privacy and Local Data Use

Net Ward does not send telemetry to the project maintainers and does not use
operator traffic for any external purpose.

In reverse proxy mode Net Ward keeps operator-owned local records
needed to detect and deflect DDoS, probe, and bot activity. Those records may
include source IPs, timestamps, request paths, selected (redacted) headers,
redacted query strings, request sizes, short redacted request-body snippets,
classifications, pattern matches, and alert metadata in the configured local
SQLite database.

Probe rows are bounded: older than `probe_retention_secs` or beyond
`probe_max_rows` are purged on write. That is the "bounded logs" guarantee —
without those caps the probe table would grow without limit.

That data stays under the operator's control. It is not uploaded, sold, shared,
or used by the Net Ward project. Its purpose is limited to local attack-point
detection, abuse-pattern review, alerting, and improving the operator's own
deflection rules. Redaction reduces accidental credential retention; it is not
a promise that no login-like value can ever appear in a local row.

Do not send real credentials, private customer data, or full traffic captures in
public issues or support requests. Share sanitized examples only.

---

## Known Limitations and Roadmap

- Some pattern kinds are intentionally conservative or deferred. Net Ward favors
  fail-open behavior over blocking uncertain traffic.
- Mirror responses are only as complete as the installed response set. Operators
  should treat them as deflection surfaces, not a full deception platform.
- Resource monitoring guidance is based on local testing and operator review, not
  automatic telemetry.

See [CHANGELOG.md](CHANGELOG.md) for release notes and planned refinements.

---

## Support

**Net Ward is free and open source, and it stays that way.** Nothing is paywalled and no feature is held back for sponsors.

If Net Ward is saving your service some grief and you'd like to help keep it tested and maintained, support is **optional** and always appreciated:

- [GitHub Sponsors](https://github.com/sponsors/Dragon-Lady)
- [Buy Me a Coffee](https://buymeacoffee.com/dragonladytools)

---

## Files

| File | Purpose |
|------|---------|
| `capture.py` | Reverse proxy and request capture |
| `classify.py` | Pattern matching and flood classification |
| `mirror.py` | Safe mirror response rendering |
| `storage.py` | SQLite persistence |
| `bootstrap.py` | Vendor pattern seeding |
| `cli.py` | Operator management commands |
| `report.py` | Read-only probe report |
| `data/vendor_patterns.json` | Bundled default probe patterns |
| `operator_layer.py` | Config validation and alert surface |

---

*[Net Ward v0.6.1](CHANGELOG.md)*
