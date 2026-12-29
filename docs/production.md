# Production Deployment & Troubleshooting Guide

This guide covers safe staging and production operation of `inspectord` across
PHP-FPM, long-running queue/HTTP workers, Docker/Kubernetes, and OpenTelemetry
Collector pipelines.

---

## 1. Recommended PHP-FPM Configuration

Use `always_on` with `conditional` to record in memory and keep slow requests,
active errors, SQL N+1s and explicitly triggered requests. With `on_demand`,
only matching head triggers start a recording. Slow or failing requests
without a head trigger are skipped.

```ini
; /etc/php/8.4/fpm/conf.d/99-inspector.ini
extension=inspector.so

inspector.enabled=1
inspector.mode=always_on
inspector.socket=/run/inspectord/inspector.sock
inspector.socket_timeout_ms=10
inspector.buffer_capacity=65536

; Capture slow requests, active errors, SQL N+1s, or explicit authenticated header triggers
inspector.trigger_mode=conditional
inspector.trigger_slow_ms=500
inspector.trigger_on_error=1
inspector.trigger_on_n_plus_one=1
inspector.trigger_header=X-Inspector-Profile
inspector.trigger_token=replace-with-random-secret
inspector.exclude_uris=/health,/ready,/metrics,/assets/*

; W3C distributed tracing
inspector.distributed_tracing=1
inspector.service_name=api-gateway
; Opt-in outbound cURL traceparent injection (strict host allowlist!)
inspector.propagate_traceparent=1
inspector.propagate_hosts=*.internal,billing-svc,catalog-svc

; Opt-in memory / allocator tracking (enable selectively or in staging)
inspector.memory_enabled=0
inspector.alloc_tracking=0
```

Set `inspector.enabled=1` and `inspector.mode=always_on` or `deep` in the
FPM master's startup INI and reload it. A pool override alone cannot install
the observer hooks. Verify `inspector_status()['observer_registered']` inside
a worker. Pools that should skip capture can set `php_admin_value[inspector.enabled] = 0`.

### Choosing a Mode

| Setting | Typical Use Case | Trade-offs |
|---|---|---|
| `always_on` + `conditional` | Staging & selective production | Skips internal functions & `/vendor/`; emits traces only on slow/error/N+1/header trigger |
| `always_on` + `on_demand` | Zero-noise production | Skips unselected requests in `RINIT` without allocating a trace. The example uses a header token. Optional query, cookie and sampled traceparent triggers are also supported |
| `always_on` + `memory_enabled=1` | Memory leak investigation | Captures signed per-span Zend memory deltas (`Memory Growth` / `Memory Released` Flame Graphs) |
| `always_on` + `alloc_tracking=1` | Churn / GC pressure investigation | Hooks ZendMM `emalloc`/`erealloc` (~21 ns per alloc+free pair on PHP 8.4) for cumulative `Alloc Bytes` / `Alloc Count` Flame Graphs |
| `deep` | Local/staging deep debugging | Observes internal PHP functions & `/vendor/`; not recommended for high-RPS production pools |

### Socket timeouts

`inspector.socket_timeout_ms` (10 ms by default) limits the connect wait and
each stall during transfer. Sending more bytes resets the stall timer.
The separate total send budget is `max(10 * socket_timeout_ms, 100 ms)`.
If delivery fails, the PHP request continues and that trace may be lost.

---

## 2. Long-Running Worker Mode (Laravel Queue, Horizon, Symfony Messenger, RoadRunner)

Long-lived CLI/worker processes execute thousands of jobs inside a single PHP
request lifecycle. Enable `inspector.worker_mode=1` so `RINIT` stays idle while
tracking persistent DB/Redis/cURL resources created during worker bootstrap, and
delimit each job with `inspector_begin()` / `inspector_flush()`:

```ini
; Worker CLI php.ini (or pass -d flags to the worker command)
extension=inspector.so
inspector.enabled=1
inspector.worker_mode=1
inspector.mode=always_on
inspector.socket=/run/inspectord/inspector.sock
inspector.trigger_mode=conditional
inspector.trigger_slow_ms=1000
inspector.trigger_memory_mb=64
inspector.trigger_on_error=1
```

### Laravel Queue / Horizon

For a dedicated Laravel 13 queue worker, register listeners in
`AppServiceProvider::boot()`. The worker emits `JobAttempted` in its
`finally` block even when an exception causes a retry. The `JobFailed`
event alone misses those attempts. Keep this integration off in web
processes and use a single top-level job per trace.

```php
use Illuminate\Queue\Events\JobAttempted;
use Illuminate\Queue\Events\JobProcessing;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Queue;

// Inside boot()
if (PHP_SAPI === 'cli' && function_exists('inspector_begin') && inspector_status()['worker_mode']) {
    Queue::before(function (JobProcessing $event): void {
        $tp = $event->job->payload()['traceparent'] ?? null;
        inspector_begin('queue', $event->job->resolveName(), is_string($tp) ? $tp : null);
    });

    Event::listen(JobAttempted::class, function (JobAttempted $event): void {
        inspector_flush();
    });
}
```

### Symfony Messenger

Run this middleware only for messages received by a dedicated worker.
Nested dispatches must not start another trace while handling the current message.
Import `Envelope`, `MiddlewareInterface`, `StackInterface` and `ReceivedStamp`.

```php
final class InspectorMiddleware implements MiddlewareInterface
{
    public function handle(Envelope $envelope, StackInterface $stack): Envelope
    {
        if (!function_exists('inspector_begin') || !inspector_status()['worker_mode']
            || !$envelope->last(ReceivedStamp::class) || inspector_status()['active']) {
            return $stack->next()->handle($envelope, $stack);
        }

        inspector_begin('messenger', $envelope->getMessage()::class);
        try {
            return $stack->next()->handle($envelope, $stack);
        } finally {
            inspector_flush();
        }
    }
}
```

### RoadRunner PSR-7 Worker Loop

Pass a path and optional query so patterns such as `/health` match. The
prebuilt extensions target NTS. The following code uses RoadRunner's
PSR-7 API and assumes a single request at a time.

```php
while ($req = $psr7->waitRequest()) {
    $uri = $req->getUri();
    $query = $uri->getQuery();
    inspector_begin(
        $req->getMethod(),
        ($uri->getPath() ?: '/') . ($query === '' ? '' : '?' . $query),
        $req->getHeaderLine('traceparent') ?: null,
        $req->getHeaders()
    );
    try {
        $resp = $app->handle($req);
        $psr7->respond($resp);
    } finally {
        inspector_flush();
    }
}
```

Key worker-mode guarantees:
- Each job gets its own W3C `trace_id`, `span_id`, per-job peak memory, and trigger evaluation.
- PHP's global `memory_get_peak_usage()` is never mutated, so Laravel `--memory` / supervisor limits keep working identically.
- Normal `exit(0)` with an un-flushed job discards cleanly; fatal crashes (`E_ERROR` / OOM) or uncaught exceptions emit the job's trace before shutdown.
- Use `inspector_reset()` to discard a job trace intentionally (for example, health pings or empty queue polls).

---

## 3. Hardening `inspectord`

### Authentication, CSRF & Socket Permissions

1. **Always bind loopback (`127.0.0.1:9090`)** behind an authenticated TLS reverse proxy (Nginx, Caddy, Envoy) or SSH tunnel.
2. **Enable Bearer/cookie auth** whenever `inspectord` is accessible on a shared host or non-loopback interface:
   - Pass `--auth-token <secret>` or set `INSPECTORD_AUTH_TOKEN=<secret>` (preferred so secrets do not appear in `ps`).
   - Browser Web UI authenticates via `POST /api/auth/login` which sets an `HttpOnly; SameSite=Strict; Path=/` cookie (`inspectord_token`). All `fetch()`, `EventSource("/api/events")`, and OTLP/Chrome Trace download links work automatically without exposing the secret in URLs or `localStorage`.
   - CLI / `curl` / `inspector-doctor --auth-token` authenticate via `Authorization: Bearer <secret>`.
   - Unauthenticated `GET /api/health` returns minimal liveness JSON (`{"status":"ok","auth_required":true}`) for Kubernetes/Docker probes without leaking trace counts or OTLP endpoints.
   - All mutating endpoints (`POST`/`DELETE`) enforce same-origin `Origin` vs `Host` CSRF validation (`403 Forbidden` on mismatch), even on unauthenticated localhost.
3. **Restrict Unix socket permissions** with `--socket-mode 0660` (shared daemon/PHP-FPM group) or `--socket-mode 0600` (same UID).

### Example `systemd` Service

```ini
# /etc/systemd/system/inspectord.service
[Unit]
Description=inspectord PHP Profiler Collector & UI
After=network.target

[Service]
Type=simple
User=inspectord
Group=www-data
RuntimeDirectory=inspectord
StateDirectory=inspectord
EnvironmentFile=-/etc/inspectord/env
ExecStart=/usr/local/bin/inspectord \
  --socket /run/inspectord/inspector.sock \
  --socket-mode 0660 \
  --db /var/lib/inspectord/inspector.db \
  --http 127.0.0.1:9090 \
  --max-traces 20000 \
  --max-db-size 2G \
  --retention 48h \
  --cleanup-interval 30s \
  --quiet
Restart=on-failure
RestartSec=2s
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/inspectord /run/inspectord

[Install]
WantedBy=multi-user.target
```

Put secrets in `/etc/inspectord/env` (mode `0600`, owned by `inspectord`):

```bash
INSPECTORD_AUTH_TOKEN=replace-with-strong-random-token
# Optional OTLP Collector sidecar forwarding:
# OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=http://127.0.0.1:4318/v1/traces
# OTEL_EXPORTER_OTLP_TRACES_HEADERS=Authorization=Bearer%20collector-key
```

### Privacy Defaults for OpenTelemetry OTLP Export

By default, `inspectord --otlp-endpoint` and `inspector-dump --otel`:
- Fingerprint SQL queries in `db.query.text` and omit ambiguous quoting dialects (`--otlp-raw-sql` / `--otel-raw-sql` / `?raw_sql=1` opts in).
- Omit `exception.message`, `exception.stacktrace`, and error message details from root `status.message` so emails, tokens, and Laravel `QueryException` bound SQL values cannot leak to third-party collectors (`--otlp-raw-errors` / `--otel-raw-errors` / `?raw_errors=1` opts in).
- Strip query strings and credentials from outbound HTTP `url.path` and normalize Redis key patterns (never capturing Redis values or `AUTH` arguments).
- Keep `inspectord` zero-dependency by pointing `--otlp-endpoint` at a local OpenTelemetry Collector HTTP sidecar (`http://127.0.0.1:4318/v1/traces`) which handles TLS, auth, and downstream routing.

---

## 4. Health & Operational Monitoring

Poll `GET /api/health` (with `Authorization: Bearer <token>` when auth is enabled):

| Field | Healthy Expectation | Action If Elevated |
|---|---|---|
| `status` | `"ok"` | Restart `inspectord` and inspect `journalctl -u inspectord` |
| `bind_non_loopback` + `auth_required` | `auth_required: true` whenever `bind_non_loopback: true` | Set `INSPECTORD_AUTH_TOKEN` or bind `127.0.0.1` |
| `ingest.dropped_overload` | `0` (steady) | Raise `trigger_slow_ms`, lower `sample_rate` if configured, or reduce `deep` usage |
| `ingest.invalid_frames` | `0` | Check for mismatched socket clients or truncated sends (`socket_timeout_ms` too low for large `deep` traces) |
| `ingest.storage_errors` | `0` | Check disk space, SQLite directory permissions, and filesystem health |
| `http.auth_failures` / `http.csrf_rejections` | Low / `0` | Investigate unauthorized callers or stale browser tabs |
| `otlp.dropped_traces` / `otlp.failed_batches` | `0` | Check collector reachability and `otlp.last_http_status` / `otlp.last_error` |

---

## 5. Troubleshooting

Run `inspector-doctor` first -- it diagnoses PHP ABI, extension loading, INI settings, socket reachability, daemon auth/security, and storage in one command:

```bash
inspector-doctor --php php8.4 --socket /run/inspectord/inspector.sock --http http://127.0.0.1:9090 --auth-token "$INSPECTORD_AUTH_TOKEN"
```

| Symptom | Likely Cause | Fix |
|---|---|---|
| `Unable to initialize module: Module compiled with module API=...` | `inspector.so` built for a different PHP minor version (8.2 vs 8.3 vs 8.4 vs 8.5) | Reinstall matching `.so` via `install.sh` or rebuild with `PHP=php8.4 PHPIZE=phpize8.4 PHP_CONFIG=php-config8.4 make ext-configure all` |
| `GLIBC_2.38 not found` or musl loader error | Running prebuilt glibc binary on Alpine/musl or glibc < 2.35 | Build from source with `./scripts/install.sh --from-source` (prebuilt binaries target glibc >= 2.35: Ubuntu 22.04+, Debian 12 bookworm+) |
| No traces appearing in Web UI | `inspector.enabled=0`, socket path mismatch, socket permissions (`EACCES`), or `trigger_mode=on_demand`/`conditional` not matching | Run `inspector-doctor`, verify `inspector.socket` matches `--socket`, verify `--socket-mode` allows the PHP-FPM user/group |
| `peak_memory_bytes` or `memory_enabled` shows `0` / `N/A` | `USE_ZEND_ALLOC=0` in environment (disables ZendMM) | Unset `USE_ZEND_ALLOC` in PHP-FPM / CLI environment |
| `Storage` panel warns pinned traces exceed limit | Too many pinned traces prevent auto-cleanup from reclaiming space | Unpin old traces in the UI or raise `--max-traces` / `--max-db-size` |
| PHP-FPM pool ignores `.htaccess` / `ini_set` for `inspector.enabled` | Core directives (`enabled`, `mode`, `memory_enabled`, `alloc_tracking`) are `PHP_INI_SYSTEM` for safety | Enable the observer in the FPM master INI, reload PHP-FPM and check `observer_registered` in the pool |
| Web UI shows `locked` badge and modal | `inspectord` started with `--auth-token` / `INSPECTORD_AUTH_TOKEN` | Sign in with the configured token; check reverse proxy passes `Cookie` and `Host` headers cleanly |
| `403 Forbidden: cross-origin request rejected` | Reverse proxy rewrites `Host` without matching browser `Origin` | Configure reverse proxy to preserve the original `Host` header (`proxy_set_header Host $http_host;`) |
