# Secure Share

Zero-knowledge secret sharing at [share.sussition.com](https://share.sussition.com).

Paste a secret, get a link. Anyone with the link can read it once (or up to N times). The server never sees the plaintext.

## How it works

Encryption happens entirely in the browser using the Web Crypto API. When you create a secret, a random 256-bit AES-GCM key is generated locally, the plaintext is encrypted, and only the ciphertext is sent to the server. The key is appended to the share URL as a fragment (`#key=...`) which browsers never include in HTTP requests or server logs.

On the receiving end, the browser fetches the ciphertext and decrypts it locally using the key from the fragment. The server is a blind store: it holds base64-encoded ciphertext and knows nothing else.

## Stack

- **Runtime**: Cloudflare Workers
- **Storage**: one Durable Object per secret (ciphertext, view count, expiry alarm); Cloudflare KV for short links
- **Crypto**: Web Crypto API, AES-256-GCM
- **Frontend**: Single HTML file, no dependencies, self-hosted fonts (`public/fonts`)

## Self-hosting

```bash
npm install
wrangler kv namespace create SECRETS
# add the returned id to wrangler.toml
wrangler dev
```

Optional: set a `SAFE_BROWSING_API_KEY` secret (`wrangler secret put SAFE_BROWSING_API_KEY`) to check new short links against Google Safe Browsing.

## API

| Method | Path | Notes |
|---|---|---|
| `POST` | `/api/secrets` | `{ c, v, ttl }` → `{ id, expires }` |
| `GET` | `/api/secrets/:id` | Consumes a view → `{ c, remaining }` |
| `GET` | `/api/secrets/:id/meta` | Doesn't consume a view → `{ expires, views }` |
| `POST` | `/api/links` | `{ url, slug? }` → `{ slug, short_url, stats_token }` |
| `GET` | `/api/links/:slug` | Needs `Authorization: Bearer <stats_token>` → `{ url, clicks, created }` |
| `GET` | `/link/:slug` | `302` to the target |

## Security

| Layer | Detail |
|---|---|
| Encryption | AES-256-GCM, client-side only |
| Key transport | URL fragment, never reaches the server |
| ID entropy | 128 bits |
| View counting | Atomic: each secret lives in its own Durable Object, so a 1-view secret is readable exactly once |
| Expiry | Durable Object alarm + expiry check on every read |
| Headers | Hash-pinned script CSP (no `unsafe-inline` scripts), HSTS, X-Frame-Options DENY, no-referrer |
| Rate limiting | Workers Rate Limiting, per IP per minute: 10 secret creates, 30 reads, 60 meta lookups, 5 link creates |
| Key hygiene | The `#key=` fragment is removed from the address bar after decryption |
| Short links | `302` (not cached), public http(s) hostnames only: no embedded credentials, IP literals, local names or links back to this service |
