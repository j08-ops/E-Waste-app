# ewaste-portal

A two-sided e-waste collection and payout portal written in C11. Households schedule doorstep pickups and receive instant wallet payouts after approving the collector's weighed quote; collectors accept open jobs, weigh items on site, pay from their wallet, and complete handover.

## Requirements

- `gcc` and `make`
- `libsqlite3-dev`
- `libssl-dev` (OpenSSL 3.x for PBKDF2-HMAC-SHA256 and random tokens)
- `pkg-config`

On Ubuntu/Debian:

```bash
sudo apt-get update && sudo apt-get install -y build-essential libsqlite3-dev libssl-dev pkg-config
```

## Build and Run

```bash
make
./ewaste-portal
```

By default it binds to `127.0.0.1:8080`, uses `ewaste.db`, and serves static files from `public/`.

Configuration via environment variables or flags (`--port`, `--host`, `--db`, `--public`):

- `EWASTE_HOST` (default `127.0.0.1`)
- `EWASTE_PORT` (default `8080`)
- `EWASTE_DB` (default `ewaste.db`)
- `EWASTE_PUBLIC_DIR` (default `public`)
- `EWASTE_ADMIN_PASS` (default `Admin@12345!` for local dev; required with 12+ chars on initial boot when `EWASTE_PROD=1`)
- `EWASTE_HTTPS=1` (adds `Secure` flag to session cookies when behind TLS proxy)
- `EWASTE_PROD=1` (hides demo OTP codes, disables collector demo self-topup, and requires `EWASTE_ADMIN_PASS` on first DB init)
- `EWASTE_TRUST_PROXY=1` (reads `X-Real-IP` / `X-Forwarded-For` when requests arrive via loopback reverse proxy)

## Tests

```bash
make test
```

You can also build with AddressSanitizer and UndefinedBehaviorSanitizer:

```bash
make asan
./ewaste-portal-asan
```

## Project Layout

- `include/`, `src/`: HTTP/1.1 socket server, JSON parser, SQLite schema/queries, PBKDF2 auth & rate limiter, REST handlers
- `public/`: frontend for login/signup (`index.html`), households (`user.html`), collectors (`collector.html`), and admin (`admin.html`)
- `infra/`: sample Caddy, nginx, systemd unit, and SQLite backup script
- `tests/`: end-to-end API and security checks
