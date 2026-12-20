# Self-host sync on your own Cloudflare

Anyone can deploy their own sync/relay on their own Cloudflare account.
No author server is used by this fork (official sync URL is empty).

## 1. Sync server (accounts/config sync)

```bash
cd sync-server-cf
npm install
npx wrangler login
npx wrangler deploy
```

- Default `ALLOW_REGISTER = "first_only"`: first account registers, then public registration closes. Recommended for personal use.
- Optional custom domain: uncomment `routes` in `wrangler.toml` with your own domain.
- Optional invite code if you open registration: `npx wrangler secret put INVITE_CODE`
- Storage: Durable Objects SQLite (`SYNC_HUB`), no extra database setup.
- In the app: Settings → Sync → self-hosted server URL = your `https://diehao-sync-server.<your-subdomain>.workers.dev` (or custom domain), set a long random passphrase.

## 2. Relay worker (QR/device transfer drops)

```bash
cd relay-worker
npx wrangler login
npx wrangler deploy
```

- Remove/replace the upstream custom-domain route in `wrangler.toml` with your own domain, or use the default `workers.dev` URL.
- Drops are encrypted client-side; relay stores ciphertext with short TTL. Treat QR/URI as a full secret.

## Security notes

- Payloads are AES-256-GCM encrypted with your passphrase; Cloudflare sees metadata only (device, time, size).
- Use a long random passphrase (upstream minimum is only 4 characters — do not use a short one).
- Do not sync full-config unless needed; it can include bridge/MCP tokens.
- Keep `first_only` unless you really need multi-user.
