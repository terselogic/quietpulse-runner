# QuietPulse Runner

Self-hosted, read-only data monitoring runner in Pure Go (`CGO_ENABLED=0`) for **PostgreSQL** and **HTTP JSON** endpoints.

Detects three silent data failures without ML overhead:
- **Freshness**: staleness (`max_age_sec`), missing timestamps, unreachable/5xx endpoints
- **Volume**: absolute floor (`min_rows`) and median-baseline drops/spikes (7–28 day window)
- **Schema Drift**: column/key additions (`info`), removals, type changes, and nullability changes (`alert`)

Notifications: Slack Incoming Webhook, Discord Webhook, HMAC-SHA256 signed Generic Webhook, and SMTP Email.

## Hosted Version

Don't want to operate your own cron, state file, or container? A managed version is available at:
- https://quietpulse-worker.c870gwvf.workers.dev

## Quick Start (Self-Hosted CLI)

```sh
go build -o runner ./cmd/runner
./runner check --config config.json --state state.json
```

Pass `--allow-private-ips` only when intentionally monitoring local or private-network targets.

## HTTP Server Mode

```sh
export RUNNER_TOKEN="replace-with-a-random-secret"
./runner serve --addr :8080
```

Endpoints (authenticated via `X-Runner-Token`, except `/healthz`):
- `GET /healthz`
- `POST /v1/check/postgres`
- `POST /v1/check/httpjson`
- `POST /v1/check/batch`
- `POST /v1/notify/email`

## Docker

```sh
docker build -t quietpulse-runner .
docker run --rm -p 8080:8080 -e RUNNER_TOKEN="replace-with-a-random-secret" quietpulse-runner
```

## Security Defaults

- SSRF guard resolves DNS inside `DialContext` and dials the validated IP directly (blocking loopback, private, link-local, metadata, and internal domains).
- PostgreSQL connections restrict DSN keywords to safe options and enforce `default_transaction_read_only=on`, `statement_timeout=9000`, `lock_timeout=2000`, and `TimeZone=UTC`.
- All HTTP checks and notifications enforce timeouts and a 5 MB response cap.

## Testing

```sh
go test -count=1 -race ./...
```

## License

GNU Affero General Public License v3.0 (`AGPL-3.0`). See [LICENSE](./LICENSE).
