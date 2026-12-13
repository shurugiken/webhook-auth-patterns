# webhook-auth-patterns

[![CI](https://github.com/shurugiken/webhook-auth-patterns/actions/workflows/ci.yml/badge.svg)](https://github.com/shurugiken/webhook-auth-patterns/actions/workflows/ci.yml)

## What it does

A focused security reference for authenticating **inbound webhooks** correctly, with short, runnable examples of three common schemes.

When a third party POSTs to your endpoint, the request arrives over the open internet. Anyone who learns the URL can hit it. The question this repo answers is: **how do you prove a webhook really came from the sender you trust, and that nobody has replayed or tampered with it?**

```
shared-secret token   →  simplest, weakest
HMAC-SHA256 signature →  the workhorse (GitHub / Stripe style)
Ed25519 signature     →  asymmetric, no shared secret on your side (Discord-interactions style)
```

---

## Why webhook auth matters

An unauthenticated webhook endpoint is a remote, unauthenticated write into your system. The realistic failure modes:

- **Forgery.** An attacker crafts a fake `payment.succeeded` event and POSTs it to you. If you only check "is this well-formed JSON," you just credited an account for free.
- **Tampering.** A man-in-the-middle (or a malicious proxy) flips a field in a legitimate event. Without an integrity check over the body, you process the altered version.
- **Replay.** An attacker captures one valid request and resends it 500 times. A signature alone does not stop this; the signature is still valid every time.
- **Timing side channels.** A naive `secret === provided` comparison returns faster on an early-byte mismatch than a late-byte mismatch, leaking the secret one byte at a time to a patient attacker.

The controls below address each of these: a **signature/MAC** for forgery + tampering, a **timestamp + tolerance window + idempotency key** for replay, and a **constant-time compare** for the timing channel.

---

## The three schemes

| | Shared-secret token | HMAC-SHA256 signature | Ed25519 signature |
|---|---|---|---|
| **How it works** | Sender and receiver both hold a secret string. Sender sends it (header / bearer). Receiver compares it to its copy. | Sender and receiver share a secret key. Sender computes `HMAC-SHA256(secret, body)` and sends the hex/base64 digest in a header. Receiver recomputes and compares. | Sender holds a **private** key; receiver holds only the matching **public** key. Sender signs `timestamp + body`; receiver verifies with the public key. |
| **Secret on receiver?** | Yes, the full secret. | Yes, the full shared key. | **No**, only a public key. A read of your config does not let an attacker forge events. |
| **Integrity (tamper-evidence) over body?** | ❌ None. The token says nothing about the payload. Flip any field and the token still matches. | ✅ Yes (the MAC covers the exact bytes). | ✅ Yes (the signature covers `timestamp + body`). |
| **Replay protection** | ❌ Not built in. Add it yourself. | ❌ Not built in. Add timestamp + window + idempotency (see the replay section below). | ❌ Not built in. The timestamp is *in* the signed material, so include + check it. |
| **When to use** | Internal-only callers, a quick spike, or transport you fully control. Lowest assurance. | The default for almost everything. Broad library support, cheap, well understood. | When you do not want the verifier to hold a forge-capable secret, or the sender mandates it (e.g. interaction-style platforms). |
| **Common pitfalls** | Using `===`/`==` (timing leak); putting the token in the URL (lands in logs/proxies); no rotation. | Signing the *parsed* JSON instead of the **raw bytes**; comparing as strings non-constant-time; forgetting the replay window. | Verifying over the body only (not `timestamp + body`); wrong key encoding (hex vs raw bytes); not gating on timestamp freshness. |

> **Rule of thumb:** reach for **HMAC-SHA256** unless the sender dictates otherwise or you have a specific reason to avoid holding a shared secret. Then use **Ed25519**. Use a bare shared-secret token only for low-stakes, internal callers.

---

## Pick a scheme

```mermaid
flowchart TD
    A[Inbound webhook to authenticate] --> B{Does the sender already\ndictate a scheme?}
    B -->|Yes| B1[Implement exactly what they specify\nmatch their header + signed-payload format]
    B -->|No| C{Do you control both\nsender and receiver?}
    C -->|Yes, internal only,\nlow stakes| D[Shared-secret token\n+ constant-time compare]
    C -->|No / external sender| E{OK for the receiver to hold\na secret that can FORGE events?}
    E -->|Yes| F[HMAC-SHA256 signature\nshared key]
    E -->|No — receiver should only verify| G[Ed25519 signature\nasymmetric: public key only]
    D --> R[Add replay protection:\ntimestamp window + idempotency]
    F --> R
    G --> R
    B1 --> R
    R --> Z[Cap body size · enforce TLS · store + rotate secrets]
```

---

## Timing-safe comparison

**Why `===` / `==` is unsafe for secrets.** Built-in string and buffer equality short-circuits: it returns the moment it finds the first differing byte. That means a wrong guess that matches the first 3 bytes takes measurably longer to reject than one that mismatches at byte 0. Over many requests an attacker measures these tiny differences and reconstructs the secret **one byte at a time**, turning a 256-bit secret from "infeasible" into "a few thousand requests."

**The fix: constant-time compare.** Look at *every* byte regardless of where the first mismatch is, accumulate the differences, and only branch at the very end on the aggregate. The runtime depends only on the *length*, not on the *contents*.

```js
// Constant-time equality: same work whether byte 0 or byte 31 differs.
function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false; // length is not secret
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i); // XOR is 0 only when equal
  }
  return diff === 0; // single branch, after touching every byte
}
```

Use the platform primitive when you have one. It is constant-time *and* battle-tested:

- **Node.js:** `crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b))` (throws if lengths differ: guard first).
- **Web Crypto / Workers / Deno:** there is no `timingSafeEqual`; prefer **`crypto.subtle.verify(...)`**, which compares in constant time internally. Only hand-roll the loop above when you must compare two opaque tokens.
- **Python:** `hmac.compare_digest(a, b)`.

See [`examples/shared-secret.js`](examples/shared-secret.js) and [`examples/shared_secret.py`](examples/shared_secret.py).

---

## Replay protection

A valid signature proves *authenticity and integrity*. It does **not** prove *freshness*. A captured-and-resent request carries a perfectly valid signature. Three layers, used together:

1. **Signed timestamp.** The sender includes the timestamp in the signed material so it cannot be altered. The HMAC examples sign `timestamp + "." + body`.
2. **Tolerance window.** Reject anything whose timestamp is outside `±N` of now (commonly **5 minutes**). This bounds how long a captured request is useful and tolerates modest clock skew. Make the timestamp part of the signed bytes so an attacker cannot just rewrite it.
3. **Idempotency / nonce store.** Within that window an attacker could still replay. Record each event id (or a hash of the signature) in a short-TTL store (e.g. the window length) and reject duplicates. This also protects you from the sender's own legitimate at-least-once retries causing double-processing.

```
fresh enough?  ──no──►  reject (stale / future)
      │ yes
seen this id?  ──yes─►  reject (replay) / ack-without-reprocessing
      │ no
record id (TTL = window) ──► process exactly once
```

Both HMAC examples ([`examples/hmac-verify.js`](examples/hmac-verify.js), [`examples/hmac_verify.py`](examples/hmac_verify.py)) implement the timestamp window; the idempotency store is application-specific (Redis/KV/DB) and shown as a hook.

---

## Body size caps

Verification hashes the **entire** body, so an unbounded body is a cheap denial-of-service: the attacker makes you allocate and hash gigabytes before you can even reject them. Cap the request body **before** reading/hashing it.

- Enforce a hard limit (e.g. `Content-Length` check + a streaming cap such as **256 KB to 1 MB**, sized to your largest legitimate payload).
- Reject oversize requests with `413 Payload Too Large` *before* computing any MAC.
- Verify against the **raw bytes** you received. Do not `JSON.parse` then re-serialize and hash that. Re-serialization changes key order/whitespace and your MAC will not match. Read the raw body once, verify, *then* parse.

---

## TLS

All of the above assumes the request body and signature arrive intact and private in transit. **Always terminate webhooks over HTTPS/TLS** (never plaintext HTTP). TLS gives you transport-level confidentiality and integrity and prevents trivial header/secret capture by a network observer. A shared-secret token in particular is only as safe as the channel: over plain HTTP it is sniffable on the wire. Reject non-TLS requests (or ensure your load balancer/edge does) and prefer modern TLS (1.2+).

---

## Secret storage and rotation

- **Never hard-code** secrets or commit them. Load from the **environment** for local/dev (`process.env`, `os.environ`) and from a **secret manager** in production (Cloudflare Secrets / AWS Secrets Manager / GCP Secret Manager / Vault). The example files read from env on purpose.
- **Least privilege + isolation.** The verifier only needs *read* on the one secret it uses. For Ed25519 the receiver holds only the **public** key. A leak of your config does not let anyone forge events. That asymmetry is the main reason to choose it.
- **Rotation.** Support **two valid secrets at once** during a rotation window: accept a request if it verifies against *either* the current or the previous secret, then retire the old one. This lets you roll keys with zero dropped webhooks. Rotate on a schedule and immediately on any suspected exposure.
- **Don't log secrets (or signatures).** Keep them out of logs, error messages, and URLs (URLs leak into proxy/access logs and browser history).

---

## Examples

| File | Scheme | Stack |
|---|---|---|
| [`examples/shared-secret.js`](examples/shared-secret.js) | Shared-secret token, constant-time compare | Node / Worker (JS) |
| [`examples/hmac-verify.js`](examples/hmac-verify.js) | HMAC-SHA256 header + replay window | Web Crypto (`crypto.subtle`) |
| [`examples/ed25519-verify.js`](examples/ed25519-verify.js) | Ed25519 signature over `timestamp + body` | Web Crypto (`crypto.subtle`) |
| [`examples/shared_secret.py`](examples/shared_secret.py) | Shared-secret token, constant-time compare | Python (`hmac.compare_digest`) |
| [`examples/hmac_verify.py`](examples/hmac_verify.py) | HMAC-SHA256 header + replay window | Python (`hmac` + `hashlib`) |

Each file is self-contained and runnable as a demo (`node examples/<file>.js` / `python examples/<file>.py`).

### Running

```bash
# JavaScript examples: Node 20 (matches CI)
node examples/shared-secret.js
node examples/hmac-verify.js
node examples/ed25519-verify.js

# Python examples — standard library only, Python 3.8+
python examples/shared_secret.py
python examples/hmac_verify.py

# Tests for malformed signatures and keys
node --test tests/signatures.test.js
python -m unittest discover -s tests
```

---

## Quick checklist

- [ ] Verify against the **raw request bytes**, not re-serialized JSON
- [ ] **Constant-time** compare (`crypto.subtle.verify`, `timingSafeEqual`, or `hmac.compare_digest`)
- [ ] **Timestamp** checked against a tolerance window (≈5 min)
- [ ] **Idempotency** store rejects duplicates inside the window
- [ ] **Body size capped** before hashing; oversize → `413`
- [ ] **TLS only**; reject plaintext
- [ ] Secrets from **env / secret manager**, supporting **dual-secret rotation**
- [ ] No secrets or signatures in logs or URLs

## Current limitations

- The signature examples reject old timestamps, but they do not remember events. A repeat inside the time window gets through unless your app tracks event IDs.
- These are verification functions only. Your server still has to use HTTPS and cap the request size before reading the body.
- The HMAC and Ed25519 examples take the body as text. A payload that changed while it was decoded will not verify.
- They read the timestamp as a number and rebuild the signed text from it. A sender that formats it another way, such as with leading zeros, gets rejected.
- Each call takes one secret or key. Rotating keys without downtime needs your own overlap logic.

## What's next

- Add a small in-memory example that rejects the second delivery of the same event.
- Use the timestamp exactly as it arrived in the header when rebuilding the signed text.

## License

MIT. See [LICENSE](LICENSE).
