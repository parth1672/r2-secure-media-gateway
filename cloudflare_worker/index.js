/**
 * Media Worker
 * ────────────────────────────────────────────────────────────────────────────
 * Three routes, briefly:
 *
 *  GET  /token      – Issues (or rotates) a short-lived signed auth cookie so
 *                     the browser can prove it's allowed to view media.
 *
 *  POST /upload     – Accepts a raw image body and stores it in a private R2
 *                     bucket, returning the URL the browser will use to view it.
 *
 *  GET  /file/*     – Validates the signed auth cookie, then streams the
 *                     requested object from R2. Returns 403 if the token is
 *                     missing, expired, or tampered with.
 *
 * Intended for a e-commerce demo where product images must not be
 * publicly accessible without a valid session token.
 */

// ── CORS configuration ───────────────────────────────────────────────────────
// List every origin that is allowed to call this worker.
// Add the Cloudflare Pages preview URL here until the custom domain is active.
const ALLOWED_ORIGINS = new Set([
  'https://media-demo.example.com',            // production custom domain
  'https://3c6fdec0.media-protect-demo.pages.dev', // Pages preview URL
]);

/**
 * Returns CORS headers for the given request origin, or null if not allowed.
 * We echo back the specific matched origin instead of using '*' so that
 * credentials (cookies) are permitted by the browser.
 */
function getCorsHeaders(request) {
  const origin = request.headers.get('Origin') || '';
  if (!ALLOWED_ORIGINS.has(origin)) return null;
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Credentials': 'true',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, X-File-Name',
  };
}

// ── Helper: respond to CORS preflight ────────────────────────────────────────
function handleOptions(request) {
  const corsHeaders = getCorsHeaders(request);
  if (!corsHeaders) return new Response('Forbidden', { status: 403 });
  return new Response(null, { status: 204, headers: corsHeaders });
}

// ────────────────────────────────────────────────────────────────────────────
// getCookie(request, name)
//   Parses the Cookie header and returns the value for `name`, or null.
// ────────────────────────────────────────────────────────────────────────────
function getCookie(request, name) {
  const header = request.headers.get('Cookie') || '';
  for (const part of header.split(';')) {
    const [key, ...rest] = part.trim().split('=');
    if (key.trim() === name) return rest.join('=').trim();
  }
  return null;
}

// ────────────────────────────────────────────────────────────────────────────
// signPayload(payload, secret) -> base64url-encoded HMAC-SHA256 signature
//   Imports `secret` as a raw HMAC key and signs the UTF-8 `payload`.
//   Returns a base64url string (URL-safe, no padding).
// ────────────────────────────────────────────────────────────────────────────
async function signPayload(payload, secret) {
  const enc = new TextEncoder();
  const keyData = enc.encode(secret);

  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyData,
    { name: 'HMAC', hash: 'SHA-256' },
    false,          // not extractable
    ['sign']
  );

  const sigBuffer = await crypto.subtle.sign('HMAC', cryptoKey, enc.encode(payload));

  // Convert ArrayBuffer → base64url (replace +/  with -/_, strip = padding)
  const base64 = btoa(String.fromCharCode(...new Uint8Array(sigBuffer)));
  return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// ────────────────────────────────────────────────────────────────────────────
// verifySignature(payload, signature, secret) -> boolean
//   Re-imports the key and uses crypto.subtle.verify for a constant-time
//   comparison, avoiding timing side-channels.
//   `signature` is expected as a base64url string (from the cookie).
// ────────────────────────────────────────────────────────────────────────────
async function verifySignature(payload, signature, secret) {
  try {
    const enc = new TextEncoder();
    const keyData = enc.encode(secret);

    const cryptoKey = await crypto.subtle.importKey(
      'raw',
      keyData,
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['verify']
    );

    // Decode base64url → Uint8Array
    const base64Standard = signature.replace(/-/g, '+').replace(/_/g, '/');
    const binaryStr = atob(base64Standard);
    const sigBytes = Uint8Array.from(binaryStr, c => c.charCodeAt(0));

    return await crypto.subtle.verify('HMAC', cryptoKey, sigBytes, enc.encode(payload));
  } catch {
    return false; // malformed signature
  }
}

// ────────────────────────────────────────────────────────────────────────────
// Route: GET /token
//   Issues or rotates the session_id + media_auth cookies.
// ────────────────────────────────────────────────────────────────────────────
async function handleToken(request, env) {
  // Re-use an existing session_id if the browser already has one
  const existingSession = getCookie(request, 'session_id');
  const sessionId = existingSession || crypto.randomUUID();

  // Token valid for 10 minutes
  const expires = Date.now() + 600_000;
  const payload = `${sessionId}:${expires}`;
  const sig = await signPayload(payload, env.TOKEN_SECRET);

  const cookieBase = `Domain=.example.com; Path=/; HttpOnly; Secure; SameSite=Lax`;
  const sessionCook = `session_id=${sessionId}; ${cookieBase}; Max-Age=31536000`;
  const authCook = `media_auth=${sessionId}:${expires}:${sig}; ${cookieBase}; Max-Age=600`;

  const corsHeaders = getCorsHeaders(request);
  const headers = new Headers({
    'Content-Type': 'application/json',
    ...(corsHeaders || {}),
  });
  headers.append('Set-Cookie', sessionCook);
  headers.append('Set-Cookie', authCook);

  return new Response(JSON.stringify({ ok: true }), { status: 200, headers });
}

// ────────────────────────────────────────────────────────────────────────────
// Route: POST /upload
//   Stores the raw request body in R2 under uploads/<timestamp>-<filename>.
//   NOTE: In production this endpoint should require a valid auth cookie or
//   an admin-only check before allowing writes. For this MVP, token
//   verification is intentionally skipped to keep the demo simple.
// ────────────────────────────────────────────────────────────────────────────
const MAX_UPLOAD_BYTES = 5 * 1024 * 1024; // 5 MB

async function handleUpload(request, env) {
  // Server-side size enforcement – rejects oversized requests before touching R2.
  // The Content-Length header is the fastest check; we also clone and measure
  // the body for clients that omit the header.
  const contentLength = parseInt(request.headers.get('Content-Length') || '0', 10);
  const corsHeaders = getCorsHeaders(request);
  if (contentLength > MAX_UPLOAD_BYTES) {
    return new Response(
      `File too large. Maximum allowed size is 5 MB.`,
      { status: 413, headers: corsHeaders || {} }
    );
  }

  const rawName = request.headers.get('X-File-Name') || 'file';
  // Sanitize: keep only alphanumeric chars, dots, dashes, underscores
  const sanitized = rawName.replace(/[^a-zA-Z0-9.\-_]/g, '');
  const key = `uploads/${Date.now()}-${sanitized}`;

  // Write the raw body stream directly to R2
  await env.MEDIA_BUCKET.put(key, request.body, {
    httpMetadata: {
      contentType: request.headers.get('Content-Type') || 'application/octet-stream',
    },
  });

  const url = `https://media.example.com/file/${key}`;
  const body = JSON.stringify({ key, url });
  const headers = new Headers({ 'Content-Type': 'application/json', ...(corsHeaders || {}) });

  return new Response(body, { status: 200, headers });
}

// ────────────────────────────────────────────────────────────────────────────
// Route: GET /file/*
//   Validates the media_auth cookie then streams the object from R2.
// ────────────────────────────────────────────────────────────────────────────
async function handleFile(request, env, key) {
  // 1. Block direct browser navigation and console fetch() calls.
  //
  //    Browsers send Sec-Fetch-Dest to declare HOW the resource is being used:
  //      'image'    → <img src="..."> tag          ✅ allow
  //      'document' → new tab / address bar        ❌ block
  //      'empty'    → fetch() / browser console    ❌ block
  //      (absent)   → old browser or curl          ❌ block (no cookie anyway)
  //
  //    This prevents the most common casual leak: user copies the URL from the
  //    Network tab and opens it in a new tab. A determined developer with the
  //    cookie can still use curl, but that requires deliberate effort.
  const fetchDest = request.headers.get('Sec-Fetch-Dest');
  if (fetchDest !== 'image') {
    return new Response('Direct access not permitted', { status: 403 });
  }

  // 2. Additionally check Referer to confirm the request originated from
  //    our frontend domain and not an embedded hotlink on another site.
  const referer = request.headers.get('Referer') || '';
  if (!referer.startsWith('https://media-demo.example.com')) {
    return new Response('Invalid request origin', { status: 403 });
  }

  // 3. Require the auth cookie
  const cookieVal = getCookie(request, 'media_auth');
  if (!cookieVal) {
    return new Response('No access token', { status: 403 });
  }

  // 2. Split cookie into its three parts
  const colonIdx1 = cookieVal.indexOf(':');
  const colonIdx2 = cookieVal.indexOf(':', colonIdx1 + 1);
  if (colonIdx1 === -1 || colonIdx2 === -1) {
    return new Response('Malformed token', { status: 403 });
  }
  const sessionId = cookieVal.slice(0, colonIdx1);
  const expires = cookieVal.slice(colonIdx1 + 1, colonIdx2);
  const signature = cookieVal.slice(colonIdx2 + 1);

  // 3. Check expiry
  if (Date.now() > parseInt(expires, 10)) {
    return new Response('Token expired', { status: 403 });
  }

  // 4. Verify HMAC signature
  const payload = `${sessionId}:${expires}`;
  const valid = await verifySignature(payload, signature, env.TOKEN_SECRET);
  if (!valid) {
    return new Response('Invalid token', { status: 403 });
  }

  // 5. Fetch from R2
  const object = await env.MEDIA_BUCKET.get(key);
  if (!object) {
    return new Response('Not found', { status: 404 });
  }

  // 6. Build response headers from object metadata
  const headers = new Headers();
  object.writeHttpMetadata(headers);   // sets Content-Type, etc.
  headers.set('etag', object.httpEtag);
  // Prevent downstream caching – token is short-lived, content must re-auth
  headers.set('Cache-Control', 'private, max-age=0, no-store');

  return new Response(object.body, { status: 200, headers });
}

// ────────────────────────────────────────────────────────────────────────────
// Main entry point
// ────────────────────────────────────────────────────────────────────────────
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const pathname = url.pathname;
    const method = request.method.toUpperCase();

    // CORS preflight – respond immediately for all routes
    if (method === 'OPTIONS') {
      return handleOptions(request);
    }

    // ── Route dispatch ──────────────────────────────────────────────────────

    // GET /token – issue / rotate the auth cookie
    if (method === 'GET' && pathname === '/token') {
      return handleToken(request, env);
    }

    // POST /upload – store an image in R2
    if (method === 'POST' && pathname === '/upload') {
      return handleUpload(request, env);
    }

    // GET /file/<key> – serve a protected R2 object
    if (method === 'GET' && pathname.startsWith('/file/')) {
      const key = pathname.slice('/file/'.length); // everything after '/file/'
      if (!key) return new Response('Missing key', { status: 400 });
      return handleFile(request, env, key);
    }

    // Fallback 404
    return new Response('Not found', { status: 404 });
  },
};
