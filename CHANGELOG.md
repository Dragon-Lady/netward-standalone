# Changelog

All notable changes to Net Ward are documented here.
Format follows Keep a Changelog. Versioning is semver.

## [0.6.1] - Unreleased

### Privacy and reliability

- The proxy forwards each visitor's cookies without retaining a shared cookie
  jar. The minimum aiohttp version is now 3.14.4.
- New POSIX databases start with owner-only permissions. Existing files keep
  their access settings.
- The first writable listener start records its mode. Use the original mode
  when upgrading and separate databases for each listener. Honeypot and
  unmarked databases support local reports only, even with a proxy config.
- The test suite exercises the installed listener and report commands.
  Clarified path and streaming limits and set the async fixture loop scope.

## [0.6.0] - 2026-12-16

### Added

- Standalone honeypot mode serves local decoys without an upstream. It defaults
  to loopback, requires explicit exposure and keeps alerts local.
- Bounded request handling, rotating JSONL events, reduced SQLite metadata
  and a packaged example configuration for the standalone listener.

## [0.5.1] - 2026-11-24

### Added

- The scanner rule now redirects requests whose entire User-Agent value matches
  `artex-recon/1.0`, case-insensitively. Operators who disabled the scanner
  rule retain that setting when definitions refresh.

## [0.5.0] - 2026-11-16

### Fixed

- Collapse repeated slashes and resolve dot segments for classification. Remove
  final-segment trailing dots, NULs and whitespace, path parameters and `::$data`
  suffixes. Forward unmatched paths and queries with their original encoding.
- Refresh bundled definitions on existing databases at startup and through
  `install-patterns`. Preserve operator enables/disables, creation timestamps,
  match counts and last-match times, including during `--force` refresh.
- Keep disabled vendor rows during expiry cleanup and preserve non-vendor
  patterns and their shared mirrors. Apply each definition refresh atomically.
- Return an uncached 503 for unmatched requests when the upstream cannot serve
  them, including classification failures, timeouts and response-size limits.
  Matched probes retain their configured decoy responses.
- Handle SIGTERM through graceful shutdown on platforms with event-loop signal
  support. Close owned storage and remove private fallback snapshots on shutdown
  and listener setup failures. SIGKILL and power loss cannot run cleanup.

### Added

- Conservative detection of PHP diagnostic files, named environment files,
  service-account credentials, credential dotfiles, private key files,
  infrastructure state, repository metadata, diagnostic logs and source backups.
- Separately enableable, disabled-by-default rules for ambiguous diagnostics,
  deployment files, runtime configuration, database downloads, site archives and
  CMS discovery. Review application routes before enabling these families.

### Upgrade notes

- Stop the proxy and back up its database before upgrading. The next startup
  automatically refreshes vendor definitions.
  Vendor-owned matching and mirror content can change; use separate operator-origin
  rules for custom definitions. Preserve the database backup for package rollback.
- The safe refresh behavior belongs to this update. Older `install-patterns
  --force` commands still reset policy and counters.

## [0.4.14] - 2026-11-10

### Fixed

- Match `/.git/HEAD` probes with the bundled Git pattern after the classifier
  normalizes path case. Regression tests exercise the real classifier.
- Remove the redundant mixed-case phpMyAdmin alternative and guard bundled
  path patterns against unescaped uppercase letters. Regex escapes keep their
  case; header patterns are unaffected.
- Render fake AWS access key IDs as `AKIA` plus 16 uppercase letters or digits,
  using a dedicated random decoy generator instead of the eight-character
  generic ID generator. No real credentials are read or created.

Existing databases retain their installed patterns and mirror templates. Both
fixes require a reviewed vendor-definition refresh for those databases; a package
upgrade alone is insufficient. Back up the stopped deployment and preserve
intentional disables and customizations before using `install-patterns --force`,
as described in the README.

If rolling back to 0.4.13 or earlier after refreshing definitions, stop the
proxy and restore the pre-refresh database backup along with the older package
before restarting. Older versions cannot render the new AWS decoy generator;
downgrading the package alone leaves an incompatible mirror definition.

## [0.4.13] - 2026-11-10

### Fixed

- Start serving even when writable SQLite initialization fails, preserving
  readable operator patterns or using bundled defaults without persistence.
  Preserve saved disables in read-only WAL databases, including committed
  changes still in the WAL; use a checked private snapshot only without sidecars.
- Keep bundled probe patterns available before a first storage read succeeds,
  preserve a warm pattern cache, and use stable fallback source IDs.
- Retrieve background probe-log errors and warn once per storage operation per
  minute, without private exception details.
- Record successful unmatched forwards as `legit` and include older successful
  `unknown` rows in clean pass-through report counts. Failed attempts, mirrors,
  matched probes, and floods are excluded.
- Match WordPress admin subpaths in the bundled vendor pattern, without
  matching lookalike prefixes. Existing databases need an explicit pattern refresh.
  `install-patterns --force` resets vendor enabled/disabled state: record and
  reapply intentional disables before restarting the proxy.
- Log upstream exceptions, timeouts, and oversized responses at warning level
  without exposing request or upstream details.
- Make the PyPI Quick Start self-contained instead of requiring a repository-only
  example config.

### Documentation

- Explain all five outage-decoy variants, their 200/429/503 statuses and stable
  selection, separately from fail-open behavior on inspection/rendering errors.
- Highlight intentional admin-path exclusions and mirror-rendering fallback.

### Known limitation

- SIGTERM (including a typical service/container stop) currently bypasses clean
  storage shutdown. In read-only fallback mode, a private temporary database
  snapshot can remain on disk, including stored probe records and client IPs.
  Its directory is owner-only (0700) and the file is 0600. Shutdown cleanup is
  tracked for a later release.

## [0.4.12] - 2026-10-23

### Fixed

- Buyer-hygiene private-term checks fail when CI requires the list and it
  is missing, instead of skipping to a green result. Local runs without
  the list still skip and say why.

## [0.4.11] - 2026-10-22

### Security

- Buyer-hygiene private-term checks load from `PUSH_GUARD_BLOCKED_TERMS` or a
  gitignored local file and skip when neither is set. The live list is no
  longer stored in source or shipped in the wheel or sdist.

### Added

- Tests that a classifier crash or mirror-render failure still forwards
  traffic and logs the failure.

### Changed

- CI `actions/checkout` and `actions/setup-python` pins now use the same
  commit SHAs as the publish workflow.
- Publish workflow scanner pin is `push-guard==0.4.3`.
- Default-mirror variant selection uses a stable digest instead of
  process-local `hash()`.
- Upstream forwarding reads the request body inside the fail-open path so a
  bad body cannot 500 the request.
- Probe-report wording now matches the digest: aggregate path counts, no
  raw IP addresses.

### Removed

- Internal operator-skill notes from the public tree.

## [0.4.10] - 2026-10-15

### Changed

- Use generic test paths and explicitly synthetic credential placeholders in
  shipped fixtures and decoy responses. This is package hygiene, not a newly
  discovered live credential or a new traffic-handling feature.
- Build and scan both release distributions before uploading through PyPI
  Trusted Publishing. The full scan requires an explicit private-term list.
- Check that the release tag matches the package version and publish only the
  scanned build artifacts, with provenance attestations enabled.

## [0.4.9] - 2026-10-06

### Added

- `netward-cli report` writes a read-only probe report (text, Markdown,
  HTML, or JSON) with per-family counts, source ranks, weak spots, and an
  alert summary. Digests use aggregate counts only. `--send` delivers one
  digest through the configured alert channels.

### Fixed

- Record each matched probe in its pattern's hit count and last matched time.
- Record pattern and flood alerts, deduplicate them in SQLite, and deliver to
  configured stdout, email, Slack, and ntfy channels with retries and receipts.

## [0.4.8] - 2026-09-27

### Security

- Request-path storage reads (`sources_lookup`, `mirror_response_lookup`) now
  fail-open like classify/mirror. SQLite lock, I/O, or corruption errors no
  longer abort the handler with 500 and black-hole the host app.
- Explicit upstream connect, total, and sock-read timeouts, plus a concurrency
  cap and a buffered-body size cap. Hung or oversized upstreams fail-open to
  the default mirror instead of pinning workers. Defaults are configurable on
  `OperatorConfig` / `example_config.json`.
- Probe-log retention (TTL + max rows) with purge on write. Sensitive headers
  (`Authorization`, `Cookie`, `Set-Cookie`, and similar) and password-like
  body/query keys are redacted before persist.

### Changed

- README Safety Model / Privacy language now matches the code: local
  operator-owned storage may retain redacted metadata; no phone-home;
  fail-open only. Fail-closed is not implemented.
- `__init__.py` no longer claims operator-selectable fail-closed, or bounded
  logs without a purge path.

## [0.4.7] - 2026-08-30

### Changed

- PyPI Homepage and Documentation now point at
  https://dragon-lady.github.io/netward-standalone/

## [0.4.6] - 2026-06-24

### Changed

- Scrubbed standalone package wording and shipped tests to remove internal
  product/team references while preserving buyer-hygiene checks.

## [0.4.5] - 2026-06-24

### Security

- Added a Ubiquiti UniFi OS management auth/update probe pattern for
  `/api/auth/validate-sso/` and `/ucs/update/latest_package` paths associated
  with `CVE-2026-34908`, `CVE-2026-34909`, and `CVE-2026-34910`.

## [0.4.4] - 2026-06-16

### Security

- Added a Cisco Catalyst SD-WAN Manager / vManage management API probe pattern
  for `dataservice` and auth/upload-adjacent paths associated with
  `CVE-2026-20262` and related June 2026 SD-WAN Manager exploitation.

## [0.4.3] - 2026-06-11

### Documentation

- Added a README happy-path example, known-limitations roadmap note, and
  changelog link from the version footer.

## [0.4.2] - 2026-06-09

### Security

- Added VerdantBamboo / BRICKSTORM appliance probe patterns for reported
  pfSense, Egnyte Storage Sync, Linux appliance implant, and cron persistence
  paths. These vendor patterns help operators mirror and log targeted probes
  for appliance malware paths used in BRICKSTORM, PLENET, and AGENTPSD-style
  activity.

## [0.4.1] - 2026-05-07

### Security

- **`basic_auth_probe` disabled by default** — the pattern fires on any well-formed
  `Authorization: Basic <base64>` header, including legitimate users authenticating
  to a Basic Auth-protected upstream. Seeded in storage with `expires_at=1` so it
  never fires on a fresh install. Enable explicitly only when your upstream does not
  use HTTP Basic Auth (see README — Optional Patterns).

- **`WWW-Authenticate` realm de-branded** — the `basic_auth_fake_realm` mirror
  response previously emitted `realm="Net Ward Maintenance ..."`, a product-name
  fingerprint detectable in one probe. Changed to the generic `realm="Restricted"`.

- **Header matchers scoped to intended header field** — `scanner_ua_probe` now
  inspects `User-Agent` only; `basic_auth_probe` inspects `Authorization` only.
  Previously all header values were scanned, causing false positives when non-auth
  headers contained scanner tool names or Base64 blobs.

- **Path matching case-normalized** — probe paths are lowercased before pattern
  matching; trailing slashes are stripped. Patterns that required exact case
  (`/PHPMYADMIN/`, `/WP-ADMIN/`) now fire correctly.

- **Header template placeholders rendered** — `mirror.fire_mirror()` previously
  left `{{...}}` placeholders unrendered in response headers, exposing a
  deception-layer fingerprint (e.g., `X-Request-Id: {{request_id}}`,
  `Location: {{honeypot_path}}`). Substitution now applies to both body and
  header values using the same rendered-vars dict, so scanner redirect targets
  are real paths and request-ID headers are real fake IDs.

- **Mirror responses default to `Server: nginx`** — mirrors without an explicit
  `Server` header previously inherited aiohttp's default
  (`Server: Python/3.X aiohttp/3.X.X`), disclosing the deception layer's
  runtime to any scanner that compared mirror responses with pass-through
  responses. Default is now `nginx`; mirrors with an explicit `Server` value
  (such as the shell-uploader 404 lookalike) keep their value unchanged.

- **Regex policy guard at pattern insertion** — pattern signatures are now
  validated against a 512-character length cap, Python's regex compiler, and
  a substring blacklist of known catastrophic-backtracking shapes
  (nested-quantifier, repeated-optional, and bounded-then-quantified
  families). Rejected patterns surface a clear `PatternPolicyError`; the
  signature itself is never echoed in logs or error messages. Closes the
  operator/mesh-supplied ReDoS vector at the insertion boundary. See
  *Known limitations* below for the v0.4.1 coverage envelope.

- **502-oracle eliminated** — when the upstream is unreachable (connection
  refused, timeout, DNS failure), the reverse-proxy layer now returns the
  default mirror response instead of bubbling a raw 502. Previously a
  misconfigured deployment let an attacker map the complete deception
  surface in one path scan: `502 = no deception handler, non-502 = handler
  exists`. Real upstream 4xx/5xx status codes are still passed through
  (those are real signals operators want to see); only connection-level
  failures collapse to the mirror.

- **DB integrity check at startup** — on POSIX systems, Net Ward now refuses
  to start if the storage path (or its parent directory, when the DB does
  not yet exist) is world-writable. The `--allow-permissive-db` flag
  overrides for unusual deployments where the operator accepts the risk.
  Windows logs an INFO-level skip message; ACL enforcement on Windows is
  out of scope for v0.4.1 and operator docs document the required
  permissions. Closes the local-pattern-injection vector in the storage
  layer.

- **Flood gate pass-through bypass** — the flood gate previously denied ALL
  traffic from a source once it tripped (30 hits/s, no decay), including
  paths that should reach the real upstream. This permanently locked out
  legitimate bursty clients (CI health checks, mobile-app refresh loops,
  NATed office IPs). Redesigned semantics: pattern matching always runs
  regardless of flood or reputation state; only requests that match a
  deception pattern receive a mirror response; non-matching requests reach
  the real upstream even from flagged sources. Closes the CRITICAL
  self-denial-of-service finding.

- **Flood gate threshold raised** — default threshold changed from 30 hits
  in 1 second to 1,000 hits in 10 seconds. The old threshold tripped on
  normal burst patterns; the new threshold requires sustained volume
  (100+ RPS for 10 seconds) before triggering.

- **Flood gate natural decay via sliding window** — the 10-second window
  automatically clears when traffic subsides. Sources that go quiet are
  unflagged within 10 seconds without any explicit timer.

- **Default mirror shape rotation** — the default mirror (used when upstream
  is unavailable or a pattern fires with no specific mirror installed)
  previously emitted a fixed `{"status":"ok",...}` JSON shape that was
  detectable under load as a fingerprint. Replaced with five variant shapes
  (JSON ok, JSON rate-limited 429, HTML 503, empty-result JSON, plain text)
  selected deterministically per `(source_id, path)` so a given source sees
  a consistent shape per path.

- **Probe count keyed on mirror-fired, not flood classification** — previously,
  any request classified as "flood" incremented `probe_count`, accelerating
  reputation escalation for legitimate bursty clients. Now only requests that
  actually fire a mirror response (matched a pattern) increment `probe_count`.

### Fixed

- `shell_uploader_probe`: `by\.php` alternation member corrected to `by`; the old
  regex matched `/by.php.php` and missed `/by.php`.

### Changed

- `scanner_ua_probe` adds `feroxbuster`, `ffuf`, `dirb`, `burpsuite`, `burp`,
  `metasploit`, and `zap` to the User-Agent alternation.
- `env_file_probe` signature expanded to catch `.envrc`, underscore-separated
  variants (`.env_local`, `.env_backup`), and nested paths beyond `app/` and `config/`.
- Storage schema migration 1: adds `header_name` column to the `patterns` table.

### Migration notes — v0.4.0 → v0.4.1

Bootstrap is idempotent: if vendor patterns already exist in your DB, the seeder
skips. This means upgrading from v0.4.0 does **not** auto-expire `basic_auth_probe`
if it was previously active. To opt out:

```bash
netward --db <path-to-netward.db> disable-pattern basic_auth_probe
```

To keep `basic_auth_probe` active (only safe when your upstream uses no Basic Auth):
no action needed — your existing enabled state is preserved.

If you upgrade and your storage path turns out to be world-writable, Net Ward
will refuse to start with a clear error message. Tighten the permissions with
`chmod 600 netward.db` (or equivalent) and restart, or pass `--allow-permissive-db`
if the permissive state is intentional for your environment.

### Known limitations

These are documented intentional gaps in v0.4.1's security coverage. v0.5
addresses each. Operators deploying Net Ward should understand them.

- **Regex policy guard is best-effort static analysis.** Substring-based
  shape detection at pattern insertion catches the most common ReDoS
  patterns (nested-quantifier and repeated-optional families) but cannot
  detect overlapping-alternation patterns like `(a|aa)+` or `(a|ab|abc)+`.
  There is no runtime ReDoS protection in v0.4.1; a pattern that bypasses
  the static guard can still cause catastrophic backtracking in production.
  Treat any untrusted regex source — operator-supplied custom patterns,
  third-party pattern bundles, future mesh-distributed patterns — as
  adversarial. v0.5 introduces a linear-time regex engine that closes both
  gaps by construction.

- **Reverse-proxy / NAT awareness deferred.** The flood gate keys on
  `request.remote`. If you deploy Net Ward behind a reverse proxy
  (nginx, Caddy, Cloudflare, ALB) without configuring `X-Forwarded-For`
  parsing manually, the flood gate sees the proxy IP for your entire user
  base and can escalate the proxy IP to a flagged source. v0.5 adds
  proxy awareness. For v0.4.1: do not deploy behind a reverse proxy
  without manual `X-Forwarded-For` handling, or accept the risk that
  shared egress IPs may be flagged.

- **Windows DB permission enforcement deferred.** The startup DB-permission
  check enforces on POSIX (`os.stat()` mode bits); on Windows it logs an
  informational skip message. Operators on Windows should ensure the
  `netward.db` path is in a directory not writable by other users. v0.5
  adds ACL-based enforcement for Windows.

- **Single-source flood-gate semantics.** Multi-source coordinated low-rate
  attacks (10 IPs each at 25 RPS) are not detected by the per-source flood
  gate. Aggregate detection is a v0.5 work item.

- **Runtime memory working set after sustained load.** Net Ward bounds its
  in-process flood windows and pattern caches, and current testing did not
  attribute sustained post-load memory growth to a confirmed Net Ward data
  leak. However, the Python runtime and native dependency stack may retain
  allocator arenas, connection-pool state, and other working-set memory
  after heavy traffic. This is normal for the Python ecosystem, but it can
  still matter on small hosts with tight memory budgets. Operators running
  continuous heavy traffic should monitor process RSS and restart the daemon
  periodically, such as weekly or when RSS exceeds 2x the post-start
  baseline. v0.5 will refine this recommendation with production telemetry
  and longer-duration soak data.

## [0.4.0] - 2026-04-30
### Added
- `pyproject.toml` enabling `pip install netward` from wheel or source
- `CHANGELOG.md` (this file) following Keep a Changelog convention
- `SECURITY.md` with vulnerability disclosure policy, supported versions,
  response SLA, and coordinated disclosure window
- `requirements.txt` annotated to document that `pynacl` is reserved for
  the v0.5 mesh layer and not exercised in v0.4

### Changed
- **BREAKING:** `netward.operator` renamed to `netward.operator_layer` to
  avoid shadowing Python's stdlib `operator` module. The shadow caused
  circular imports when builds or tools ran from inside the package
  directory. Update imports:
  `from netward.operator import X` → `from netward.operator_layer import X`

## [0.3.0] - 2026-04-30
### Added
- Apache 2.0 license and notice files.
- Docker image with multi-stage build, non-root runtime user, and config mount support at `/etc/netward/`.
- Operator README with quickstart, configuration, verification, and command reference.
- `example_config.json` with annotated operator fields.
- Buyer hygiene test gate for source cleanliness.
- `OperatorConfig.storage_path` field for configurable SQLite storage.

### Changed
- `mirror.user_agent_echo` now prefers the already-extracted `probe.request.user_agent` field.
- `random_int` mirror generator now caches parsed bounds.

### Fixed
- Pattern storage adapter now round-trips `expires_at`.
- Schema migrations now sort by target version before application.

## [0.2.0] - 2026-04-30
### Added
- Eleven-pattern vendor deception set that installs automatically on first run.
- `bootstrap.install_vendor_patterns`, with idempotent install behavior.
- Pattern management CLI commands: `install-patterns`, `list-patterns`, `disable-pattern`, and `enable-pattern`.
- Vendor pattern validation gate covering regex compilation, mirror cross-references, PII guard compatibility, hostile-marker checks, and false-positive sanity.

## [0.1.0] - 2026-04-30
### Added
- `capture` aiohttp reverse proxy with fail-open routing.
- `classify` path/header pattern matching, flood detection, and source reputation updates.
- `mirror` template substitution with XSS-safe user-agent echo and PII guard.
- `operator` config validation and alert deduplication.
- `storage` SQLite backend with schema migrations and idempotent CRUD operations.
- Seventy-nine tests across seven modules.

## [0.0.0] - 2026-04-30
### Added
- Schema contract using `TypedDict` definitions for source, pattern, probe, mirror response, mesh intel, trust, node, and operator entities.
- Module placeholders for capture, classify, mirror, operator, and mesh.
- Sixteen contract round-trip tests.
