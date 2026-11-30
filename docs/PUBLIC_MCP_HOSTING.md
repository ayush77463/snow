# SNOW Remote MCP & Relay Hosting Guide (`v7.1.0`)

**Branch:** `master_snow` (`a657ad5`)<br/>
**Options Covered:**
1. **Payload-Blind Relay Hub (`src/snow/relay/`)** — Render Free Tier ([render.yaml](../render.yaml)) or Docker container providing `/v1/tunnel` E2E WebSockets and `/u/<SNOW_ID>/mcp` reverse proxy for both Windows PCs and standalone Android phones.
2. **Always-On Cloud VPS Gateway (`deploy/`)** — Caddy (automatic Let's Encrypt TLS) + `RemoteMcpGateway` (`:8771`).
3. **Ephemeral Workstation Tunnel (`snow expose`)** — Zero-port-forwarding Cloudflare or Tailscale HTTPS tunnel while your laptop is awake.

---

## 1. Hosting Comparison

| Deployment Option | Uptime | PC Needed Online? | Relay Caps & Notes |
| :--- | :--- | :--- | :--- |
| **Render / Docker Relay Hub** ([render.yaml](../render.yaml), [Dockerfile](../src/snow/relay/Dockerfile)) | 24/7 (free plan sleeps idle) | No — Android `/u/<PHONE_SNOW_ID>/mcp` works standalone | Payload-blind (`<= 100 MiB` transfers, `<= 512 KiB` / `<= 5 FPS` screen share, `100 MiB/hr` default rolling quota, `2 MiB` forwarded HTTP MCP payload). |
| **Cloud VPS Gateway** ([deploy/docker-compose.yml](../deploy/docker-compose.yml)) | 24/7 | Routes local/paired mesh via gateway | Full Caddy TLS 1.3 + OAuth 2.1 + PKCE + CIMD SSRF protection; non-root container UID `10001`. |
| **Laptop Tunnel (`snow expose`)** | While PC awake | Yes | Fastest zero-server setup (`snow expose --provider cloudflared` or `tailscale`). |

---

## 2. Option A: Self-Host the Relay Hub (Docker / Render)

### Using Render
Deploy directly from [render.yaml](../render.yaml) (configured for [src/snow/relay/Dockerfile](../src/snow/relay/Dockerfile)):
- Exposes health endpoint `/health` returning `{"status": "healthy", "service": "snow-relay", ...}`.
- Uses `SNOW_RELAY_HOST=0.0.0.0`, `SNOW_RELAY_ENABLED=1`, and auto-generated `SNOW_RELAY_SECRET`.
- **Important Free-Tier Caveat:** Render's `free` plan spins down after inactivity, adding a cold-start delay to the first request after idle.

### Using Docker
```powershell
docker build -f src/snow/relay/Dockerfile -t snow-relay .
docker run -d --name snow-relay `
  -p 8770:8770 `
  -e SNOW_RELAY_ENABLED=1 `
  -e SNOW_RELAY_SECRET="<generate-random-secret>" `
  snow-relay
```
Key environment tunables (`src/snow/relay/config.py`):
- `SNOW_RELAY_MAX_FRAME_SIZE` (default `25 MiB`)
- `SNOW_RELAY_MAX_QUOTA` (default `100 MiB` per hour)
- `SNOW_RELAY_MAX_CONNS_PER_GROUP` (default `10`)
- `SNOW_RELAY_MAX_HTTP_FORWARD_BYTES` (default `2 MiB`)

---

## 3. Option B: Cloud VPS Gateway (`deploy/`)

1. Enter `deploy/` and configure environment variables:
   ```bash
   cd deploy
   cp .env.example .env
   ```
   Set `SNOW_DOMAIN`, `CADDY_ACME_EMAIL`, and `SNOW_MCP_PUBLIC_URL=https://mcp.yourdomain.com`.
2. Start Caddy + `RemoteMcpGateway`:
   ```bash
   docker compose up -d
   curl -I https://mcp.yourdomain.com/health
   curl https://mcp.yourdomain.com/.well-known/oauth-authorization-server
   ```
3. Point your remote AI connector to `https://mcp.yourdomain.com/mcp`.

---

## 4. Security Properties
- **No Unauthenticated Access:** Every `/mcp` request requires an OAuth 2.1 PKCE (`S256`) Bearer token; Relay Hub `/u/{snow_id}/*` reverse-proxy forwards OAuth directly to the target PC or Android endpoint while holding zero decryption keys for `/v1/tunnel`.
- **SSRF & Proxy Safety:** `RemoteMcpGateway` restricts `X-Forwarded-For` parsing to `SNOW_MCP_TRUSTED_PROXIES` (`127.0.0.1,::1` default) and binds CIMD fetches via `PinnedIPHTTPSConnection` rejecting private/loopback/link-local ranges.
- **Principal Enforcement:** All remote AI invocations run strictly under `ExecutionPrincipal.AI_MCP`.
