# SNOW Remote MCP & Relay Hosting Guide

Covers remote connectivity options on `master_snow` (`v7.1.0`):

1. **Payload-blind Relay Hub** (`src/snow/relay/`) for Render ([render.yaml](../render.yaml)) or Docker, providing `/v1/tunnel` E2E WebSockets and `/u/<SNOW_ID>/mcp` reverse proxy for both Windows PCs and standalone Android phones.
2. **Always-on VPS Gateway** (`deploy/`) running Caddy (automatic Let's Encrypt TLS) in front of `RemoteMcpGateway` (`:8771`).
3. **Ephemeral Workstation Tunnel** (`snow expose`) over Cloudflare Quick Tunnel or Tailscale Funnel while your PC is awake.

---

## Option Comparison

| Option | Uptime | PC Required? | Limits & Notes |
| :--- | :--- | :--- | :--- |
| Render / Docker Relay Hub ([render.yaml](../render.yaml), [Dockerfile](../src/snow/relay/Dockerfile)) | 24/7 (free plan sleeps idle) | No for Android `/u/<PHONE_SNOW_ID>/mcp` | Holds zero decryption keys; caps files at 100 MiB (100 MiB/hr default quota), screen share at 512 KiB / 5 FPS, and forwarded HTTP payloads at 2 MiB. |
| Cloud VPS Gateway ([deploy/docker-compose.yml](../deploy/docker-compose.yml)) | 24/7 | Routes connected devices | Caddy TLS 1.3 + OAuth 2.1 + PKCE + CIMD SSRF pinning; runs as non-root UID `10001`. |
| Laptop Tunnel (`snow expose`) | While PC is awake | Yes | Zero external infra (`snow expose --provider cloudflared` or `tailscale`). |

---

## Self-Hosting the Relay Hub

### Render
Deploy from [render.yaml](../render.yaml) (builds [src/snow/relay/Dockerfile](../src/snow/relay/Dockerfile)):
- `/health` returns `{"status": "healthy", "service": "snow-relay", ...}`.
- Sets `SNOW_RELAY_HOST=0.0.0.0`, `SNOW_RELAY_ENABLED=1`, and auto-generates `SNOW_RELAY_SECRET`.
- On Render's `free` plan, the service spins down after idle periods and cold-starts on the next request.

### Docker
```powershell
docker build -f src/snow/relay/Dockerfile -t snow-relay .
docker run -d --name snow-relay `
  -p 8770:8770 `
  -e SNOW_RELAY_ENABLED=1 `
  -e SNOW_RELAY_SECRET="<generate-random-secret>" `
  snow-relay
```

Configurable limits in `src/snow/relay/config.py`:
- `SNOW_RELAY_MAX_FRAME_SIZE` (default `25 MiB`)
- `SNOW_RELAY_MAX_QUOTA` (default `100 MiB` per hour)
- `SNOW_RELAY_MAX_CONNS_PER_GROUP` (default `10`)
- `SNOW_RELAY_MAX_HTTP_FORWARD_BYTES` (default `2 MiB`)

---

## Cloud VPS Gateway (`deploy/`)

1. Configure environment variables:
   ```bash
   cd deploy
   cp .env.example .env
   ```
   Set `SNOW_DOMAIN`, `CADDY_ACME_EMAIL`, and `SNOW_MCP_PUBLIC_URL=https://mcp.yourdomain.com`.
2. Start the stack and verify discovery metadata:
   ```bash
   docker compose up -d
   curl -I https://mcp.yourdomain.com/health
   curl https://mcp.yourdomain.com/.well-known/oauth-authorization-server
   ```
3. Point your remote AI connector to `https://mcp.yourdomain.com/mcp`.

---

## Security Notes

- Every `/mcp` request requires an OAuth 2.1 PKCE (`S256`) Bearer token; `/u/{snow_id}/*` reverse-proxy routes forward auth cleanly to the target PC or phone without granting decryption keys to the Relay Hub.
- `RemoteMcpGateway` limits `X-Forwarded-For` trust to `SNOW_MCP_TRUSTED_PROXIES` (`127.0.0.1,::1` default) and pins CIMD HTTP connections via `PinnedIPHTTPSConnection`, rejecting private/loopback/link-local targets.
- All remote tool executions run strictly as `ExecutionPrincipal.AI_MCP`.
