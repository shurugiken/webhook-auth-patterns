// shared-secret.js
//
// Scheme 1: shared-secret token.
// The sender presents a secret string in a header; the receiver compares it
// to its own copy of the same secret. The ONLY subtle part is the comparison:
// it must be constant-time so an attacker cannot recover the secret by timing
// how long a rejection takes.
//
// Works in plain Node.js and Worker-style runtimes. The demo uses Node.js.
// For Node specifically, prefer crypto.timingSafeEqual (see note below); this
// hand-rolled version is shown so the mechanism is explicit and portable.

/**
 * Constant-time string comparison.
 *
 * A normal `a === b` short-circuits at the first differing character, so a
 * near-correct guess is rejected *slightly slower* than a wildly wrong one.
 * That timing difference leaks the secret one byte at a time. Here we touch
 * every character and branch only once, at the end, on the accumulated diff —
 * so the runtime depends on the length, never on the contents.
 *
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
function timingSafeEqual(a, b) {
  // Length is not secret; an early length check is fine.
  if (a.length !== b.length) return false;

  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    // XOR is 0 only when the char codes match. OR-accumulate so a single
    // mismatch anywhere leaves a non-zero result.
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Authenticate a request carrying a shared-secret token.
 *
 * @param {string|null|undefined} presentedToken  value from the auth header
 * @param {string} expectedSecret                  your copy of the secret
 * @returns {boolean}
 */
function verifySharedSecret(presentedToken, expectedSecret) {
  if (typeof presentedToken !== 'string' || presentedToken.length === 0) {
    return false;
  }
  return timingSafeEqual(presentedToken, expectedSecret);
}

// --- Tiny usage demo -------------------------------------------------------
// Pretend this is a webhook handler. The secret comes from the environment
// (never hard-code it); we fall back to a placeholder so the demo runs.
function runDemo() {
  const SECRET = process.env.WEBHOOK_SECRET || 'demo-shared-secret-value';

  // Simulate an incoming request header (e.g. "X-Webhook-Token").
  const incoming = {
    headers: { 'x-webhook-token': SECRET }, // a forged one would differ
  };

  const token = incoming.headers['x-webhook-token'];
  const ok = verifySharedSecret(token, SECRET);
  console.log('valid token   ->', ok); // true

  const forged = verifySharedSecret('not-the-secret', SECRET);
  console.log('forged token  ->', forged); // false
}

if (import.meta.url.startsWith('file:') && typeof process !== 'undefined' && process.argv?.[1]) {
  import('node:url').then(({ pathToFileURL }) => {
    if (import.meta.url === pathToFileURL(process.argv[1]).href) runDemo();
  });
}

export { timingSafeEqual, verifySharedSecret };

// Note (Node.js): the standard-library equivalent is
//   import { timingSafeEqual as nodeTSE } from 'node:crypto';
//   nodeTSE(Buffer.from(a), Buffer.from(b))   // throws if lengths differ
// Use that in Node; it is constant-time and maintained for you.
