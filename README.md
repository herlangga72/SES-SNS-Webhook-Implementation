# ses-handler

High-performance Rust webhook handler for AWS SES tracer events delivered via Amazon SNS, with local `libsql` (Turso) buffering and a dedicated 60-second ClickHouse drainer.

## Architecture

```text
AWS SES -> SNS (ses-event)
  -> https://ses-handler.herlangga.web.id/ (nginx -> 127.0.0.1:3000)
  -> ses-handler (Axum + mimalloc + X.509 cert cache)
  -> Bounded MPSC channel (10,000) -> libsql WAL (batched every 50ms / 100 events)
  -> Dedicated OS thread (every 60s) -> ClickHouse (JSONEachRow -> ses.emails, WIB +07:00)
```

- **Resilient to home internet drops:** `ses-handler` runs on the VPS (`server.herlangga.web.id`), buffers events in `ses_traces.db`, and drains to your home ClickHouse over WireGuard (`10.144.240.2:8123`) once connectivity is available.
- **Auto-cleanup:** Drained rows are deleted from `ses_traces` after ClickHouse confirms `200 OK`.
- **Suppression list:** `Permanent` bounces and `Complaint` events are recorded in `suppressed_emails`.

## Project Structure

- `src/main.rs` — Axum HTTP server, `mimalloc` global allocator, panic hook, routes
- `src/ses.rs` — SNS envelope & SES event deserialization (`Send`, `Delivery`, `Bounce`, `Complaint`, `Open`, `Click`, `DeliveryDelay`, `Reject`)
- `src/verify.rs` — AWS SNS `SHA1`/`SHA256` signature verification with `RwLock` X.509 certificate cache
- `src/db.rs` — `libsql` storage, automatic schema migration, batched MPSC writer, WIB (`+07:00`) timestamp formatting
- `src/clickhouse.rs` — Dedicated single-threaded ClickHouse drainer (`FORMAT JSONEachRow`)

## Endpoints

- `POST /` and `POST /sns/ses` — AWS SNS webhook (`SubscriptionConfirmation`, `Notification`, `UnsubscribeConfirmation`)
- `GET /health` — Health check (`200 ok`)
- `GET /traces/:message_id` — Query buffered traces by SES `messageId`

## Configuration (Baked-in Defaults)

All defaults are baked into the binary; environment variables are optional overrides:

| Variable | Default | Description |
|---|---|---|
| `BIND_ADDR` | `0.0.0.0:3000` | HTTP listen address |
| `DATABASE_PATH` | `ses_traces.db` | Local `libsql` file path |
| `CLICKHOUSE_URL` | `http://192.168.10.254:8123` | ClickHouse HTTP endpoint (set to `http://10.144.240.2:8123` on VPS) |
| `CLICKHOUSE_DATABASE` | `ses` | Target ClickHouse database |
| `CLICKHOUSE_TABLE` | `emails` | Target ClickHouse table |
| `CLICKHOUSE_USER` | `default` | ClickHouse username |
| `CLICKHOUSE_PASSWORD` | `bhpums2024` | ClickHouse password |
| `DRAIN_INTERVAL_SECS` | `60` | Drain interval in seconds |
| `DRAIN_BATCH_SIZE` | `1000` | Max rows per ClickHouse batch |
| `SKIP_SNS_VERIFY` | `0` | Set to `1` to skip SNS signature verification (local testing only) |
| `RUST_LOG` | `ses_handler=info` | Log level (`debug`, `info`, `warn`, `error`) |

## Build & Test

```bash
cargo test
cargo build --release
```

## Deploy to `server.herlangga.web.id`

```bash
scp target/release/ses-handler herlangga@server.herlangga.web.id:~/ses-handler/ses-handler.new
ssh herlangga@server.herlangga.web.id "mv ~/ses-handler/ses-handler.new ~/ses-handler/ses-handler && sudo systemctl restart ses-handler"
```

### Server Helper Scripts

- `~/ses-handler/install-systemd.sh` — Installs and enables `/etc/systemd/system/ses-handler.service`
- `~/ses-handler/set-clickhouse-url.sh [URL]` — Updates `CLICKHOUSE_URL` in systemd (default: `http://10.144.240.2:8123`) and restarts the service
