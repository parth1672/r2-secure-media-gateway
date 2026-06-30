# R2 Secure Media Gateway

> **A lightweight, serverless approach to making media files significantly harder to download — using a private Cloudflare R2 bucket protected by a Cloudflare Worker with short-lived signed tokens.**

---

## The Problem

A common challenge in e-commerce, digital content, and media-rich applications is protecting assets from casual downloading. The moment a media file has a **public URL**, anyone can:

- Copy the URL from the browser's Network tab and open it in a new tab
- `curl` or `wget` the URL directly
- Hotlink it from another website
- Share or scrape it freely

The hard truth: **you cannot prevent a determined developer from downloading a file their browser has already rendered.** If the browser can display it, the bytes exist somewhere in memory or disk cache.

However, you *can* make unauthorized access significantly harder by:
1. Keeping files in a **private bucket** with no public URL
2. Gating every file request behind a **short-lived, signed token**
3. Rejecting requests that don't originate from **your specific frontend** (via `Sec-Fetch-Dest` and `Referer` checks)
4. Keeping the token **rotating** so a leaked URL expires quickly

This project implements exactly that — at near-zero cost on Cloudflare's infrastructure.

---

## How It Works

### Architecture

![Secure Media Delivery Architecture](docs/architecture.png)

### Flow Overview

| Step | What Happens |
|------|-------------|
| **① Token Request** | On page load (and every 60 seconds), the frontend calls `GET /token` |
| **② Cookie Issued** | The Worker generates an HMAC-SHA256 signed cookie (`media_auth`) with a 10-minute TTL |
| **③ File Request** | When an `<img>` tag loads, the browser sends `GET /file/<key>` with the cookie automatically |
| **④ Validation** | Worker checks: valid cookie format → not expired → HMAC signature matches → `Sec-Fetch-Dest: image` → correct `Referer` |
| **⑤ R2 Fetch** | Only if all checks pass, the Worker fetches the object from the private R2 bucket |
| **⑥ Stream** | The binary response is streamed directly to the browser |

If any validation step fails → **`403 Forbidden`**. The R2 bucket is never exposed publicly.

---

## Security Layers

### 1. Private R2 Bucket
The bucket has **no public access policy**. There is no direct URL to any object — all access goes through the Worker.

### 2. HMAC-SHA256 Signed Token
The `media_auth` cookie contains:
```
<session_id>:<expires_timestamp>:<hmac_signature>
```
The signature is computed using `crypto.subtle` (constant-time HMAC verification, no timing side-channels). Tampering with any part of the cookie invalidates the signature.

### 3. Short-Lived Expiry (10 minutes)
Even if someone extracts the cookie from their browser, it expires in 10 minutes. The frontend keeps rotating it every 60 seconds so legitimate users are never affected.

### 4. `Sec-Fetch-Dest` Header Check
Modern browsers send a `Sec-Fetch-Dest` header that declares *how* the resource is being used:

| Value | Scenario | Allowed? |
|-------|----------|----------|
| `image` | `<img src="...">` tag | ✅ Yes |
| `document` | New tab / address bar | ❌ No |
| `empty` | `fetch()` / browser console | ❌ No |
| *(absent)* | `curl`, old browser | ❌ No |

This blocks the most common casual leak: a user copying a URL from the Network tab and opening it in a new tab — they'd get `403 Direct access not permitted`.

### 5. `Referer` Domain Check
The Worker additionally verifies the `Referer` header to ensure requests originate from your frontend domain, blocking hotlinking from third-party sites.

### 6. Tab Visibility Awareness
The frontend uses the **Page Visibility API** to pause token refresh when the tab is hidden and immediately issue a fresh token when the tab becomes active again. This prevents stale tokens without unnecessary network requests.

### 7. Anti-Casual-Download Frontend Hints
The frontend applies:
- `user-select: none` and `-webkit-user-drag: none` via CSS
- `oncontextmenu="return false"` to disable right-click save
- `draggable="false"` on `<img>` elements

> **Note:** These are UI deterrents, not security controls. A developer using DevTools can still download any rendered image. The true protection comes from layers 1–6 above.

---

## Project Structure

```
r2-secure-media-gateway/
├── cloudflare_worker/
│   ├── index.js          # Worker source — token, upload, and file routes
│   ├── wrangler.toml     # Worker name, R2 binding, custom domain route
│   └── .dev.vars         # Local dev secrets (never commit this!)
├── frontend/
│   └── index.html        # Demo frontend with token refresh & upload UI
├── docs/
│   └── architecture.png  # Architecture diagram
└── .gitignore
```

---

## Token Refresh Timing

The token refresh interval is controlled by `REFRESH_MS` in `frontend/index.html`:

```js
const REFRESH_MS = 60_000; // 60 seconds — adjust as needed
```

The Worker issues tokens with a **10-minute TTL** (`600_000` ms in `handleToken`):

```js
const expires = Date.now() + 600_000; // 10 minutes
```

> **Rule of thumb:** keep `REFRESH_MS` well below the token TTL so users are never caught with an expired token mid-session.

---

## API Endpoints

### `GET /token`
Issues or rotates the session. Sets two `HttpOnly; Secure; SameSite=Lax` cookies:
- `session_id` — permanent session identifier (1 year max-age)
- `media_auth` — short-lived signed token (10 min max-age)

### `POST /upload`
Stores a raw image body in the private R2 bucket under `uploads/<timestamp>-<filename>`.  
- Max file size: **5 MB** (enforced server-side via `Content-Length` and client-side before the request)
- Filename sanitized to alphanumeric + `.`, `-`, `_` only
- Returns `{ key, url }` JSON

### `GET /file/<key>`
Validates the `media_auth` cookie and streams the R2 object.  
Returns `403` for: missing token, expired token, invalid HMAC, wrong `Sec-Fetch-Dest`, or wrong `Referer`.

---

## Deployment Guide

### Prerequisites
- A [Cloudflare account](https://dash.cloudflare.com/sign-up) (free tier is sufficient)
- **Cloudflare CLI (`wrangler`)** — [Installation docs →](https://developers.cloudflare.com/workers/wrangler/install-and-update/)
- Node.js ≥ 18

### Step 1 — Install Wrangler

```bash
npm install -g wrangler
```

Authenticate with your Cloudflare account:

```bash
wrangler login
```

### Step 2 — Create the Private R2 Bucket

```bash
wrangler r2 bucket create media-bucket
```

> The bucket is private by default. Do **not** add a public access policy.

### Step 3 — Configure `wrangler.toml`

Open `cloudflare_worker/wrangler.toml` and update the following:

```toml
name = "media-worker"
main = "index.js"
compatibility_date = "2025-06-01"

# Replace with your actual domain
routes = [
  { pattern = "media.yourdomain.com/*", zone_name = "yourdomain.com" }
]

[[r2_buckets]]
binding    = "MEDIA_BUCKET"
bucket_name = "media-bucket"   # must match the name from Step 2
```

### Step 4 — Set the Token Secret

Generate a strong random secret and store it as an encrypted Worker secret:

```bash
# Generate a secret (example using openssl)
openssl rand -base64 32

# Store it in Cloudflare's secret store
cd cloudflare_worker
wrangler secret put TOKEN_SECRET
# Paste your secret when prompted
```

> Secrets are encrypted by Cloudflare and injected at runtime as `env.TOKEN_SECRET`. They are never stored in plain text.

### Step 5 — Update CORS and Domain References in Code

In `cloudflare_worker/index.js`, update the allowed origins:

```js
const ALLOWED_ORIGINS = new Set([
  'https://yourdomain.com',         // your production frontend
  'https://your-pages.pages.dev',   // Cloudflare Pages preview URL (if using)
]);
```

Update the cookie domain and referer check:

```js
// In handleToken():
const cookieBase = `Domain=.yourdomain.com; Path=/; HttpOnly; Secure; SameSite=Lax`;

// In handleFile():
if (!referer.startsWith('https://yourdomain.com')) { ... }
```

In `frontend/index.html`, update the worker base URL:

```js
const WORKER_BASE = 'https://media.yourdomain.com';
```

### Step 6 — Local Development (Optional)

Create a `.dev.vars` file (already in `.gitignore`):

```bash
# cloudflare_worker/.dev.vars
TOKEN_SECRET=some-local-test-secret-value
```

Start the local dev server:

```bash
cd cloudflare_worker
wrangler dev
```

> `wrangler dev` reads `.dev.vars` automatically and binds R2 locally.

### Step 7 — Deploy

```bash
cd cloudflare_worker
wrangler deploy
```

Wrangler will output the Worker URL. If you configured a custom domain route in Step 3, Cloudflare will automatically create the DNS record on your zone.

### Step 8 — Deploy the Frontend

Open `frontend/index.html` in any static hosting service:

- **Cloudflare Pages** (recommended for zero-config HTTPS)
- Netlify, Vercel, GitHub Pages, or any CDN

For Cloudflare Pages:

```bash
# From the project root
wrangler pages deploy frontend --project-name media-protect-demo
```

---

## Local Dev Quick Start

```bash
# Clone the repo
git clone https://github.com/your-username/r2-secure-media-gateway.git
cd r2-secure-media-gateway

# Set up local secret
echo 'TOKEN_SECRET=dev-secret-change-me' > cloudflare_worker/.dev.vars

# Start worker locally
cd cloudflare_worker
npx wrangler dev

# Open frontend/index.html in your browser
# (update WORKER_BASE to http://localhost:8787 for local testing)
```

---

## Cost Comparison: AWS S3 + CloudFront vs. Cloudflare R2 + Workers

One of the primary motivations for this architecture was cost. A common starting point — S3 + CloudFront — becomes expensive as media usage grows.

### Monthly Estimate (100 GB storage, 500 GB egress/month, 10M requests)

| Cost Component | AWS S3 + CloudFront | Cloudflare R2 + Workers |
|----------------|:-------------------:|:-----------------------:|
| **Storage** (100 GB) | ~$2.30 | ~$1.50 |
| **Egress / Data Transfer** (500 GB) | ~$42.50 ¹ | **$0.00** ² |
| **Requests** (10M GET) | ~$4.00 + $7.50 CF | ~$3.60 |
| **Worker / Lambda@Edge** | ~$5.00+ | ~$0.00 ³ |
| **Estimated Monthly Total** | **~$61 – $80+** | **~$5 – $6** |

¹ CloudFront charges ~$0.085/GB for the first 10 TB (US/EU). S3 → CloudFront transfer adds ~$0.00/GB but S3 → internet is ~$0.09/GB if bypassed.  
² **Cloudflare R2 has zero egress fees.** No charge for data transferred out to the internet.  
³ Workers free tier includes 100,000 requests/day. Paid plan ($5/month) covers 10M requests/month.

> **⚠️ Prices above are as of 30/06/2026.** Cloud pricing changes frequently — always verify against the official pricing pages before making infrastructure decisions:
> - [Cloudflare R2 Pricing](https://developers.cloudflare.com/r2/pricing/)
> - [Cloudflare Workers Pricing](https://developers.cloudflare.com/workers/platform/pricing/)
> - [AWS S3 Pricing](https://aws.amazon.com/s3/pricing/)
> - [AWS CloudFront Pricing](https://aws.amazon.com/cloudfront/pricing/)

---

## Limitations & Honest Caveats

- **Not DRM.** A developer who wants your image *will* get it — the browser has to render it, meaning the bytes are in memory. This approach raises the effort bar significantly but is not a cryptographic guarantee.
- **Cookie-scoped.** Protection works only in browsers. Server-to-server access (e.g., a backend scraper with the right cookie) can still work if the attacker extracts the cookie.
- **Upload endpoint is unprotected in this MVP.** The `/upload` route does not require an auth check. In production, add an admin secret header or session check before allowing writes.
- **No rate limiting.** The token endpoint can be called freely. Add Cloudflare Rate Limiting rules on the `/token` route in production.

---

## License

MIT

---

<sub>MVP made with [Antigravity](https://antigravity.dev)</sub>
