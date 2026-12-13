// hmac-verify.js
//
// Scheme 2: HMAC-SHA256 signature (GitHub / Stripe style).
// The sender and receiver share a secret key. The sender computes
//   HMAC-SHA256(secret, `${timestamp}.${rawBody}`)
// and sends the digest in a header (e.g. "X-Signature") plus the timestamp.
// The receiver recomputes it over the EXACT raw bytes and compares in
// constant time, then enforces a replay window on the timestamp.
//
// Uses the Web Crypto API (crypto.subtle), available in Node 18+, Cloudflare
// Workers, Deno, and modern browsers. crypto.subtle.verify() does the
// comparison in constant time for us.

const encoder = new TextEncoder();

/** Import a raw secret as an HMAC-SHA256 key usable for verify(). */
async function importHmacKey(secret) {
  return crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,            // not extractable
    ['verify', 'sign']
  );
}

/** Convert a hex string (the signature header) to a Uint8Array. */
function hexToBytes(hex) {
  if (typeof hex !== 'string') throw new Error('invalid hex signature');
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (clean.length !== 64 || /[^0-9a-f]/i.test(clean)) throw new Error('invalid hex signature');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.substr(i * 2, 2), 16);
  }
  return out;
}

/**
 * Verify an HMAC-SHA256-signed webhook.
 *
 * @param {object}  args
 * @param {string}  args.rawBody          raw request body, exactly as received
 * @param {string}  args.signatureHex     hex digest from the signature header
 * @param {string|number} args.timestamp  unix seconds from the timestamp header
 * @param {string}  args.secret           shared secret key
 * @param {number} [args.toleranceSec=300] replay window in seconds (default 5m)
 * @param {number} [args.nowSec]          override "now" (for tests)
 * @returns {Promise<{ok: boolean, reason?: string}>}
 */
async function verifyHmacWebhook({
  rawBody,
  signatureHex,
  timestamp,
  secret,
  toleranceSec = 300,
  nowSec = Math.floor(Date.now() / 1000),
}) {
  let signatureBytes;
  try {
    signatureBytes = hexToBytes(signatureHex);
  } catch {
    return { ok: false, reason: 'malformed signature' };
  }

  // 1) Replay window: reject stale or future-dated requests. The timestamp is
  //    part of the signed material below, so an attacker cannot rewrite it
  //    without invalidating the signature.
  const ts = Number(timestamp);
  if (!Number.isFinite(ts)) return { ok: false, reason: 'bad timestamp' };
  if (Math.abs(nowSec - ts) > toleranceSec) {
    return { ok: false, reason: 'timestamp outside tolerance window' };
  }

  // 2) Recompute the MAC over the SIGNED payload: `${timestamp}.${rawBody}`.
  //    Hash the raw bytes — never a re-serialized JSON object.
  const signedPayload = `${ts}.${rawBody}`;
  const key = await importHmacKey(secret);
  const ok = await crypto.subtle.verify(   // constant-time internally
    'HMAC',
    key,
    signatureBytes,
    encoder.encode(signedPayload)
  );

  if (!ok) return { ok: false, reason: 'signature mismatch' };

  // 3) Idempotency hook (application-specific): record an event id / signature
  //    hash in a short-TTL store and reject duplicates within the window.
  //    if (await store.seen(signatureHex)) return { ok: false, reason: 'replay' };
  //    await store.remember(signatureHex, toleranceSec);

  return { ok: true };
}

// --- Tiny usage demo -------------------------------------------------------
if (import.meta.url.startsWith('file:') && typeof process !== 'undefined' && process.argv?.[1] &&
    import.meta.url === (await import('node:url')).pathToFileURL(process.argv[1]).href) {
  const SECRET = process.env.WEBHOOK_SECRET || 'demo-hmac-secret';

  // Simulate the SENDER signing an event (your real sender does this).
  const body = JSON.stringify({ id: 'evt_123', type: 'order.created' });
  const ts = Math.floor(Date.now() / 1000);
  const key = await importHmacKey(SECRET);
  const sigBuf = await crypto.subtle.sign('HMAC', key, encoder.encode(`${ts}.${body}`));
  const sigHex = [...new Uint8Array(sigBuf)]
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

  // Now act as the RECEIVER.
  console.log('valid         ->', await verifyHmacWebhook({
    rawBody: body, signatureHex: sigHex, timestamp: ts, secret: SECRET,
  }));

  console.log('tampered body ->', await verifyHmacWebhook({
    rawBody: body.replace('order.created', 'order.refunded'),
    signatureHex: sigHex, timestamp: ts, secret: SECRET,
  }));

  console.log('stale (replay)->', await verifyHmacWebhook({
    rawBody: body, signatureHex: sigHex, timestamp: ts, secret: SECRET,
    nowSec: ts + 3600, // an hour later — outside the 5-minute window
  }));
}

export { verifyHmacWebhook, importHmacKey };
