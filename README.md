# nodeguard

A small, zero-dependency Go reverse-proxy guard that sits between your existing reverse proxy (nginx, Caddy, HAProxy, Traefik, etc.) and one or more Cosmos SDK / CometBFT node RPC (`26657`) and LCD (`1317`) pools.

## Features

- **Bounded compute concurrency + per-contract caps:** Caps in-flight compute queries (`/compute/`, `/secret/compute/`, and `/secret.compute.` gRPC-Web paths) per backend (default `5`, max `6`), queues short bursts in a bounded FIFO queue, and returns `429 Retry-After: 1` when saturated. Optional per-contract concurrency (`per_contract_max`) and token-bucket rate caps (`per_contract_rps` / `per_contract_burst`) use a bounded-memory LRU/TTL tracker (4,096 entries max) so hot or randomized contract queries cannot saturate the shared queue or grow memory.
- **Dedicated `simulate` gate:** Decouples `/cosmos/tx/v1beta1/simulate`, `/cosmos.tx.v1beta1.Service/Simulate`, and `/app/simulate` (HTTP, JSON-RPC, and WebSocket) from compute per-contract buckets into a dedicated gate (`simulate.*`) with per-IP token-bucket RPS/burst, per-IP concurrency, optional fleet-wide concurrency (`global_max`), and per-node concurrency (default `16`, max `64`).
- **Bounded singleflight micro-cache:** Optional (default-on) bounded-memory LRU cache (`cache.*`, default `64 MiB`) with singleflight request coalescing for configured read-only GET routes (short TTL for `/status`, `/abci_info`, `/cosmos/base/tendermint/v1beta1/{node_info,syncing,blocks/latest}`; medium TTL for `/cosmos/staking/v1beta1/validators`, `/cosmos/bank/v1beta1/supply`, and module param/escrow reads; immutable LRU for finalized `/block?height=N` at `N <= latest - 2`, `/tx?hash=H`, and `/cosmos/tx/v1beta1/txs/{hash}`). Non-200 responses, JSON-RPC errors, POST broadcasts, `/simulate`, and account-specific queries are never cached.
- **Power-of-Two-Choices (P2C) backend selection & pooled keep-alive transport:** Routes non-gated RPC and LCD requests using P2C least-in-flight selection across healthy backends over pooled keep-alive connections (`MaxIdleConns: 1024`, `MaxIdleConnsPerHost: 64`).
- **Optional `rl-auth` HTTP/1.1 keep-alive `forwardAuth` binary (`cmd/rl-auth`):** Zero-dependency Go `forwardAuth` token-bucket limiter serving `/check?group=...` over HTTP/1.1 keep-alive with sharded buckets and background/SIGHUP limits reload.
- **Bounded `abci_query` concurrency gating:** Gates `GET /abci_query`, JSON-RPC `POST /` (single requests and batches with at most one non-compute `abci_query`; compute `abci_query` requires a single JSON-RPC object), LCD REST/gRPC-Web `abci_query`, and WebSocket `abci_query` frames through dedicated per-node concurrency semaphores and FIFO queues (`abci.*`), while fast non-ABCI RPC calls (`/status`, `/health`, `/block`, `/tx`, `broadcast_tx_*`, etc.) bypass the semaphore. Compute queries and listing routes (`/compute/v1beta1/codes`, `/compute/v1beta1/contracts/{code_id}`) routed via LCD or `abci_query` also apply per-contract/bucket and compute concurrency limits.
- **Request policy across HTTP, JSON-RPC, gRPC-Web, and WebSocket:** Enforces pagination caps (`limit`, `offset <= 10000`, and `count_total` on bounded routes) across REST and gRPC-Web, caps JSON-RPC batch size (max `64` items), requires bounded tx/block search and WebSocket `subscribe` queries (max `512` bytes, `8` exact predicates, `5` active subscriptions per session), inspects uncompressed gRPC-Web payloads (compressed or malformed frames are rejected), and blocks sensitive node methods (`dump_consensus_state`, `net_info`, `unconfirmed_txs`, `genesis`, `dial_*`, `unsafe_*`) across GET params, JSON-RPC single/batch POST bodies, and WebSocket frames.
- **Optional config-driven User-Agent rate limits:** Define `ua_rate_limits` rules with case-insensitive `prefixes`, `exact`, and `contains` matchers, optional `hosts` filters, and per-rule token buckets (`rps` / `burst`) returning `429 Retry-After: 1`. When empty, unmatched traffic runs with zero extra lock overhead.
- **WebSocket connection limits and frame controls:** Caps open `/websocket` connections per client IP (default `16`, grouping non-loopback IPv6 addresses by `/64` prefix and unwrapping IPv4-mapped IPv6), per pool (optional `pools.<name>.ws_max`, with automatic minimum per-pool floor reservation across multi-pool setups), and process-wide (`ws_max`, default `1024`). Per-host `exempt_ws_per_ip` applies a default per-IP ceiling of `ws_max / 2` unless explicitly overridden via per-pool or per-host `ws_per_ip`. Enforces a per-connection post-handshake frame rate limit (`ws_msgs_per_sec` / `ws_msgs_burst`) and an application-frame idle timeout (`ws_app_idle_timeout_ms`).
- **Bounded request-body and reply memory budgets:** Enforces configurable global in-flight HTTP request-body (`max_inflight_body_bytes`, default `512 MiB`) and buffered gated-reply (`max_inflight_reply_bytes`, default `512 MiB`) byte budgets, each with a per-IP ceiling (`min(64 MiB, budget / 8)`), accounted incrementally and returning `503 Retry-After: 1` when exhausted.
- **Health probing with consecutive-failure hysteresis & multi-pool routing:** Probes `health_url` (checking HTTP 2xx, RPC `catching_up`, and LCD `syncing`) and requires `health_fail_threshold` (default `3`) consecutive failed probes before draining a healthy backend, recovering immediately on a single healthy check. Supports either a single default pool (`rpc_backends` / `lcd_backends`) or named `pools` routed by `Host` header (`hosts`), with live hot-reload via file watch or `SIGHUP`.

### When you probably do not need it

- **Private validator or sentry with RPC/LCD closed to the outside world** (firewalled to loopback or private peers only).
- **TLS termination or general volumetric DDoS / IP rate limiting** — keep handling TLS and IP rate limits in your outer reverse proxy or firewall; `nodeguard` handles node-aware query policy and concurrency gating behind it.

## Quick start

Requires Go 1.24+ (stdlib only, no external dependencies).

```bash
make build
cp config.example.json config.json
# Edit rpc_backends and lcd_backends if your node is not on 127.0.0.1:26657 / 127.0.0.1:1317
./nodeguard -check -config config.json
./nodeguard -config config.json
```

Default loopback listeners:

| Listener | Bind address      | Default upstream  |
|----------|-------------------|-------------------|
| RPC      | `127.0.0.1:18657` | `127.0.0.1:26657` |
| LCD      | `127.0.0.1:18317` | `127.0.0.1:1317`  |

Point your outer reverse proxy at `127.0.0.1:18657` (RPC + `/websocket`) and `127.0.0.1:18317` (LCD). Ready-to-use snippets for nginx, Caddy, HAProxy, and systemd live in [`deploy/`](deploy/).

## Configuration

See [`config.example.json`](config.example.json). Changes are picked up automatically (1 s poll) or via `systemctl reload nodeguard` (`SIGHUP`) without dropping in-flight requests.

| Field | Default | Purpose |
|-------|---------|---------|
| `rpc_listen` / `lcd_listen` | `127.0.0.1:18657` / `18317` | Loopback bind addresses |
| `rpc_backends` / `lcd_backends` | `[]` | Default pool upstream URLs with per-backend `health_url` |
| `pools` / `hosts` | `{}` / `{}` | Optional named backend pools (`rpc_backends`, `lcd_backends`, optional `compute`/`abci`/`ws_max`/`ws_per_ip` overrides) and `Host` routing (`"pool"` or `{"pool":"...","exempt_ws_per_ip":true,"ws_per_ip":...}`) |
| `trusted_proxies` | loopback CIDRs | Proxies trusted for `X-Forwarded-For` / `X-Real-IP` |
| `ws_per_ip` / `ws_max` | `16` / `1024` | Global per-IP and total WebSocket connection limits (`pools.<name>.ws_max` sets explicit per-pool quotas; multi-pool setups reserve a minimum floor per RPC pool; `exempt_ws_per_ip` defaults to `ws_max / 2` unless `ws_per_ip` is set on the host or pool) |
| `ws_msgs_per_sec` / `ws_msgs_burst` | `60` / `120` | Per-connection post-handshake WebSocket frame rate limit and burst |
| `ws_app_idle_timeout_ms` | `900000` (15 m) | Max idle time without application WebSocket frames |
| `max_inflight_body_bytes` | `536870912` (512 MiB) | Global in-flight HTTP request-body byte budget (per-IP cap `min(64 MiB, budget / 8)`, charged incrementally as bytes are read) |
| `max_inflight_reply_bytes` | `536870912` (512 MiB) | Global in-flight buffered reply byte budget for gated responses (per-IP cap `min(64 MiB, budget / 8)`, held until client writes finish) |
| `compute.per_node_max` | `5` (hard max `6`) | Max concurrent compute queries per physical node across LCD, RPC, and WebSocket |
| `compute.queue_max` | `64` | Max queued compute requests before `429` |
| `compute.queue_timeout_ms` | `12000` | Max wait in compute queue before `429` |
| `compute.backend_timeout_ms` | `30000` | Upstream response timeout |
| `compute.per_contract_max` | `0` (off) | Optional max concurrent compute queries per contract address |
| `compute.per_contract_rps` / `per_contract_burst` | `0` (off) | Optional per-contract token-bucket RPS and burst |
| `abci.per_node_max` | `4` (max `32`) | Max concurrent `abci_query` calls per RPC backend |
| `abci.queue_max` / `queue_timeout_ms` | `64` / `12000` | Bounded FIFO queue for `abci_query` bursts |
| `abci.backend_timeout_ms` | `30000` | Upstream timeout for gated `abci_query` requests |
| `simulate.per_node_max` | `16` (max `64`) | Max concurrent simulate calls per physical backend across LCD, RPC, and WebSocket |
| `simulate.queue_max` / `queue_timeout_ms` | `128` / `12000` | Bounded FIFO queue for simulate bursts |
| `simulate.per_ip_rps` / `per_ip_burst` / `per_ip_max` | `5.0` / `15` / `4` | Per-IP simulate token bucket (`0` disables) and per-IP concurrency limit |
| `simulate.global_max` | `0` (off) | Optional pool-wide simulate concurrency cap |
| `cache.enabled` | `true` | Enable bounded singleflight micro-cache for configured read-only GET routes |
| `cache.max_bytes` / `max_entry_bytes` | `67108864` / `2097152` | Total cache byte budget (`64 MiB`) and max single cached response (`2 MiB`) |
| `cache.short_ttl_ms` / `medium_ttl_ms` / `immutable_ttl_ms` | `1500` / `8000` / `600000` | TTLs for tip status, list/param reads, and finalized block/tx lookups |
| `ua_rate_limits` | `[]` | Optional User-Agent rate-limit rules (`name`, optional `hosts`, `prefixes`, `exact`, `contains`, `rps`, `burst`) |
| `health_interval_ms` / `health_timeout_ms` | `10000` / `3000` | Backend health probe interval and timeout |
| `health_fail_threshold` | `3` (range `1..10`) | Consecutive probe failures before draining a healthy backend |

### Multi-pool and optional rules example

```json
{
  "rpc_listen": "127.0.0.1:18657",
  "lcd_listen": "127.0.0.1:18317",
  "pools": {
    "mainnet": {
      "rpc_backends": [
        { "name": "rpc-0", "url": "http://192.0.2.10:26657", "health_url": "http://192.0.2.10:26657/status" }
      ],
      "lcd_backends": [
        { "name": "lcd-0", "url": "http://192.0.2.10:1317", "health_url": "http://192.0.2.10:1317/cosmos/base/tendermint/v1beta1/syncing" }
      ]
    },
    "testnet": {
      "rpc_backends": [
        { "name": "test-rpc-0", "url": "http://198.51.100.10:26657", "health_url": "http://198.51.100.10:26657/status" }
      ],
      "lcd_backends": [
        { "name": "test-lcd-0", "url": "http://198.51.100.10:1317", "health_url": "http://198.51.100.10:1317/cosmos/base/tendermint/v1beta1/syncing" }
      ]
    }
  },
  "hosts": {
    "rpc.example.com": "mainnet",
    "lcd.example.com": "mainnet",
    "partner-rpc.example.com": { "pool": "mainnet", "exempt_ws_per_ip": true },
    "testnet-rpc.example.com": "testnet",
    "testnet-lcd.example.com": "testnet"
  },
  "compute": {
    "per_node_max": 5,
    "per_contract_max": 2,
    "per_contract_rps": 10,
    "per_contract_burst": 20
  },
  "abci": {
    "per_node_max": 4,
    "queue_max": 64,
    "queue_timeout_ms": 12000
  },
  "ua_rate_limits": [
    {
      "name": "generic-cli",
      "hosts": ["rpc.example.com", "lcd.example.com"],
      "prefixes": ["custom-bot/"],
      "exact": ["scraper"],
      "contains": ["crawler"],
      "rps": 2.0,
      "burst": 4
    }
  ],
  "health_fail_threshold": 3
}
```

`GET /_health` on either loopback listener returns JSON backend, gate (compute, RPC ABCI, and LCD ABCI), per-contract, block reason, User-Agent limiter, and per-pool status. This endpoint is restricted to direct loopback connections (requests arriving with forwarding headers get `404`).

## Systemd install

```bash
sudo install -m 0755 nodeguard /usr/local/bin/nodeguard
sudo install -d -m 0755 /etc/nodeguard
sudo install -m 0644 config.json /etc/nodeguard/config.json
sudo install -m 0644 deploy/nodeguard.service /etc/systemd/system/nodeguard.service
sudo systemctl daemon-reload
sudo systemctl enable --now nodeguard
```

Reload config without restart:

```bash
sudo systemctl reload nodeguard
```

## Development

```bash
make test    # run tests with race detector
make vet     # static analysis
make clean   # remove binary
```

## License

See LICENSE file.
