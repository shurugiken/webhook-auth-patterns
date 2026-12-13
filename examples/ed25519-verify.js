// ed25519-verify.js
//
// Scheme 3: Ed25519 signature (Discord-interactions style).
// The sender holds a PRIVATE key and signs `${timestamp}${rawBody}`. The
// receiver holds only the matching PUBLIC key and verifies. Because the
// receiver never holds a forge-capable secret, a leak of its config does not
// let anyone mint fake events — that asymmetry is the whole point.
//
// Uses Web Crypto (crypto.subtle) with the standard { name: 'Ed25519' }
// algorithm. Supported in Node 18.4+, current Cloudflare Workers, Deno, and
// modern browsers. crypto.subtle.verify() is constant-time.

const encoder = new TextEncoder();

/** Convert a hex string to a Uint8Array. */
function hexToBytes(hex, length) {
  if (typeof hex !== 'string') throw new Error('invalid hex');
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (clean.length !== length || /[^0-9a-f]/i.test(clean)) throw new Error('invalid hex');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.substr(i * 2, 2), 16);
  }
  return out;
}

/**
 * Import a 32-byte Ed25519 public key (hex) for verification.
 *
 * On legacy runtimes that predate the standard identifier, swap
 * { name: 'Ed25519' } for { name: 'NODE-ED25519', namedCurve: 'NODE-ED25519' }.
 */
async function importEd25519PublicKey(publicKeyHex) {
  return crypto.subtle.importKey(
    'raw',
    hexToBytes(publicKeyHex, 64),
    { name: 'Ed25519' },
    false,        // not extractable
    ['verify']
  );
}

/**
 * Verify an Ed25519-signed webhook.
 *
 * @param {object} args
 * @param {string} args.rawBody        raw request body, exactly as received
 * @param {string} args.signatureHex  signature header (hex, 64 bytes)
 * @param {string|number} args.timestamp  timestamp header (signed alongside body)
 * @param {string} args.publicKeyHex  the sender's Ed25519 public key (hex)
 * @param {number} [args.toleranceSec=300] replay window in seconds
 * @param {number} [args.nowSec]       override "now" (for tests)
 * @returns {Promise<{ok: boolean, reason?: string}>}
 */
async function verifyEd25519Webhook({
  rawBody,
  signatureHex,
  timestamp,
  publicKeyHex,
  toleranceSec = 300,
  nowSec = Math.floor(Date.now() / 1000),
}) {
  let signatureBytes, key;
  try {
    signatureBytes = hexToBytes(signatureHex, 128);
    key = await importEd25519PublicKey(publicKeyHex);
  } catch {
    return { ok: false, reason: 'malformed signature or key' };
  }

  // 1) Replay window. The timestamp is part of the signed bytes below, so it
  //    cannot be altered without breaking the signature.
  const ts = Number(timestamp);
  if (!Number.isFinite(ts)) return { ok: false, reason: 'bad timestamp' };
  if (Math.abs(nowSec - ts) > toleranceSec) {
    return { ok: false, reason: 'timestamp outside tolerance window' };
  }

  // 2) Verify the signature over `${timestamp}${rawBody}` (raw bytes).
  const ok = await crypto.subtle.verify(
    { name: 'Ed25519' },
    key,
    signatureBytes,
    encoder.encode(`${ts}${rawBody}`)
  );

  return ok ? { ok: true } : { ok: false, reason: 'signature mismatch' };
}

// --- Tiny usage demo -------------------------------------------------------
if (import.meta.url.startsWith('file:') && typeof process !== 'undefined' && process.argv?.[1] &&
    import.meta.url === (await import('node:url')).pathToFileURL(process.argv[1]).href) {
  // Generate a throwaway keypair so the demo is self-contained. In production
  // you hold ONLY the public key; the sender keeps the private key.
  const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const pubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  const pubHex = [...pubRaw].map((b) => b.toString(16).padStart(2, '0')).join('');

  // SENDER side: sign `${ts}${body}`.
  const body = JSON.stringify({ id: 'evt_456', type: 'subscription.updated' });
  const ts = Math.floor(Date.now() / 1000);
  const sigBuf = await crypto.subtle.sign({ name: 'Ed25519' }, pair.privateKey, encoder.encode(`${ts}${body}`));
  const sigHex = [...new Uint8Array(sigBuf)].map((b) => b.toString(16).padStart(2, '0')).join('');

  // RECEIVER side: verify with the public key only.
  console.log('valid         ->', await verifyEd25519Webhook({
    rawBody: body, signatureHex: sigHex, timestamp: ts, publicKeyHex: pubHex,
  }));

  console.log('tampered body ->', await verifyEd25519Webhook({
    rawBody: body.replace('updated', 'deleted'),
    signatureHex: sigHex, timestamp: ts, publicKeyHex: pubHex,
  }));
}

export { verifyEd25519Webhook, importEd25519PublicKey };
