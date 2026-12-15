# nodeguard

A small, zero-dependency Go reverse-proxy guard that sits between your existing reverse proxy (nginx, Caddy, HAProxy, etc.) and a Cosmos SDK / CometBFT node's RPC (`26657`) and LCD (`1317`) ports.

## When this helps

Use `nodeguard` if your node serves public or partner RPC/LCD/WebSocket traffic behind a reverse proxy and you see any of the following:

- **Query spikes slow down or stall block sync / signing:** Heavy concurrent compute queries (`/compute/`, `/secret/compute/`, and `/secret.compute.` gRPC-Web paths) can saturate node execution threads. `nodeguard` caps in-flight compute queries per backend (default `5`, max `6`), queues short bursts in a bounded FIFO queue, and returns `429 Retry-After: 1` when saturated so the node keeps processing blocks smoothly.
- **Expensive or malformed RPC / LCD queries pile up:** `nodeguard` enforces pagination caps, requires bounded tx/block search queries, inspects uncompressed gRPC-Web payloads (compressed frames are rejected), and blocks sensitive node methods (such as `dump_consensus_state`, `net_info`, `unconfirmed_txs`, `genesis`, `dial_*`, `unsafe_*`) across GET params, JSON-RPC single/batch POST bodies, and WebSocket frames.
- **WebSocket connection fan-out:** Caps open `/websocket` connections per client IP (default `16`) and process-wide (default `1024`), while inspecting every client frame.
- **Multiple backend nodes behind one proxy:** Balances across healthy backends using configurable `health_url` probes (e.g. RPC `/status` checking `catching_up`, LCD `/cosmos/base/tendermint/v1beta1/syncing` checking `syncing`) and hot-reloads `config.json` without dropping in-flight queries.

### When you probably do not need it

- **Private validator or sentry with RPC/LCD closed to the outside world** (firewalled to loopback or private peers only).
- **Static TLS termination or general DDoS / volumetric rate limiting** — keep handling TLS and IP rate limits in your outer reverse proxy or firewall; `nodeguard` handles node-aware query policy and compute concurrency behind it.

## Quick start

Requires Go 1.22+ (stdlib only, no external dependencies).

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

| Field                        | Default           | Purpose |
|------------------------------|-------------------|---------|
| `rpc_listen` / `lcd_listen`  | `127.0.0.1:18657` / `18317` | Loopback bind addresses |
| `rpc_backends` / `lcd_backends` | `127.0.0.1:26657` / `1317` | Upstream node URLs with per-backend `health_url` |
| `trusted_proxies`            | loopback CIDRs    | Proxies trusted for `X-Forwarded-For` / `X-Real-IP` |
| `ws_per_ip` / `ws_max`       | `16` / `1024`     | WebSocket connection limits |
| `compute.per_node_max`       | `5` (hard max `6`)| Max concurrent compute queries per backend |
| `compute.queue_max`          | `64`              | Max queued compute requests before `429` |
| `compute.queue_timeout_ms`   | `12000`           | Max wait in queue before `429` |
| `compute.backend_timeout_ms` | `30000`           | Upstream response timeout |

`GET /_health` on either loopback listener returns JSON backend and concurrency status. This endpoint is restricted to direct loopback connections (requests arriving with forwarding headers get `404`).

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
