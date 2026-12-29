# glicc-panel

Lightweight custom **Rust + Axum** web UI for managing **Incus** containers and VMs (`panel.glicc.id`).

## Features

- Warm editorial UI (`paper` / `sand` / `sun` / `grape` / `ink`, sticky sidebar, card views for Images, Storage, Networks, Operations, Host & auth).
- **Session-authenticated login page** (`/login`, `/logout`) with `ADMIN_USER`, `ADMIN_PASSWORD`, and `SESSION_SECRET` loaded from `.env` (HMAC-SHA256 signed `HttpOnly` cookie, constant-time comparison).
- **Native Incus 6.0 Unix socket client** (`INCUS_SOCKET=/var/lib/incus/unix.socket`) — zero mTLS cert juggling on the host, strictly CPU/RAM (0 MB GPU VRAM).
- Single static binary with HTML embedded via `include_str!`.

## Requirements

- Rust toolchain (`cargo` / `rustc` 1.80+)
- Incus 6.0 daemon with Unix socket access (`/var/lib/incus/unix.socket`)

## Quick Start

```bash
cp .env.example .env
# Edit .env and set a strong ADMIN_PASSWORD and SESSION_SECRET

cargo run --release
```

Listens on `http://127.0.0.1:5000` by default (ready to sit behind Cloudflare Tunnel).

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `BIND_ADDR` | `127.0.0.1:5000` | Listen address |
| `INCUS_SOCKET` | `/var/lib/incus/unix.socket` | Path to Incus Unix socket |
| `ADMIN_USER` | `admin` | Login username |
| `ADMIN_PASSWORD` | *(required)* | Login password |
| `SESSION_SECRET` | *(required)* | Random secret for HMAC session signing |

## API Endpoints

- `GET /api/health` — public health check
- `GET /login`, `POST /login`, `POST /logout` — auth flow
- `GET /api/instances`, `POST /api/instances`
- `POST /api/instances/:name/state` (`start` / `stop` / `restart` / `freeze` / `unfreeze`)
- `DELETE /api/instances/:name`
- `GET /api/images`, `DELETE /api/images/:fingerprint`
- `GET /api/storage`
- `GET /api/networks`
- `GET /api/operations`
- `GET /api/host`

## E2E Tests

```bash
cargo test
```

Runs integration tests against the real Axum router covering `/api/health`, auth redirects, `401` API guards, bad/good login, `HttpOnly` cookie signing, authenticated dashboard & API access, and logout.
