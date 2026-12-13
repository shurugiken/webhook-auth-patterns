import assert from 'node:assert/strict';
import test from 'node:test';
import { spawnSync } from 'node:child_process';
import { createHmac, generateKeyPairSync, sign } from 'node:crypto';
import { copyFileSync, cpSync, mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyHmacWebhook } from '../examples/hmac-verify.js';
import { verifyEd25519Webhook } from '../examples/ed25519-verify.js';

const rawBody = '{"name":"caf\u00e9"}';
const timestamp = 123;
const secret = 'test-secret-not-real';
const request = { rawBody, timestamp, nowSec: timestamp };
const hmacSignature = createHmac('sha256', secret)
  .update(timestamp + '.' + rawBody).digest('hex');
const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const publicKeyHex = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url').toString('hex');
const edSignature = sign(null, Buffer.from(timestamp + rawBody), privateKey).toString('hex');

function malformed(length) {
  return [undefined, null, 123, new String('0'.repeat(length)), '',
    '0'.repeat(length - 2), '0'.repeat(length + 2), '0'.repeat(length - 1),
    '0'.repeat(length - 1) + 'g', '0'.repeat(length - 1) + '\u00e9',
    '0'.repeat(length) + '\n', '0x' + '0'.repeat(length - 1) + ' '];
}

test('HMAC rejects malformed signature headers', async () => {
  for (const signatureHex of malformed(64)) {
    assert.deepEqual(await verifyHmacWebhook({ ...request, secret, signatureHex }),
      { ok: false, reason: 'malformed signature' });
  }
});

test('Ed25519 rejects malformed signature headers', async () => {
  for (const signatureHex of malformed(128)) {
    assert.deepEqual(await verifyEd25519Webhook({ ...request, publicKeyHex, signatureHex }),
      { ok: false, reason: 'malformed signature or key' });
  }
});

test('Ed25519 rejects malformed public keys', async () => {
  for (const publicKeyHex of malformed(64)) {
    assert.deepEqual(await verifyEd25519Webhook({ ...request, publicKeyHex, signatureHex: edSignature }),
      { ok: false, reason: 'malformed signature or key' });
  }
});

test('HMAC and Ed25519 accept upper-case hex and an optional prefix', async () => {
  for (const prefix of ['', '0x']) {
    assert.deepEqual(await verifyHmacWebhook({
      ...request, secret, signatureHex: prefix + hmacSignature.toUpperCase(),
    }), { ok: true });
    assert.deepEqual(await verifyEd25519Webhook({
      ...request, publicKeyHex: prefix + publicKeyHex.toUpperCase(),
      signatureHex: prefix + edSignature.toUpperCase(),
    }), { ok: true });
  }
});

const demos = {
  'shared-secret.js': [
    'valid token   -> true',
    'forged token  -> false',
  ],
  'hmac-verify.js': [
    'valid         -> { ok: true }',
    "tampered body -> { ok: false, reason: 'signature mismatch' }",
    "stale (replay)-> { ok: false, reason: 'timestamp outside tolerance window' }",
  ],
  'ed25519-verify.js': [
    'valid         -> { ok: true }',
    "tampered body -> { ok: false, reason: 'signature mismatch' }",
  ],
};

for (const [file, expected] of Object.entries(demos)) {
  test(`${file} runs as a demo from a path with a space`, (t) => {
    const folder = mkdtempSync(fileURLToPath(new URL('./webhook demo-', import.meta.url)));
    t.after(() => rmSync(folder, { recursive: true, force: true }));
    cpSync(new URL('../examples/', import.meta.url), join(folder, 'examples'), { recursive: true });
    copyFileSync(new URL('../package.json', import.meta.url), join(folder, 'package.json'));

    const result = spawnSync(process.execPath, [join('examples', file)], {
      cwd: folder, encoding: 'utf8', env: { WEBHOOK_SECRET: secret },
    });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(result.stdout.trimEnd().split(/\r?\n/), expected);
  });
}

for (const [context, args, setup] of [
  ['with an entry argument', ['entry.js'], ''],
  ['without an entry argument', [], ''],
  ['without a process global', [], 'delete globalThis.process;'],
]) {
  test(`importing the examples is silent ${context}`, () => {
    const imports = Object.keys(demos).map((file) =>
      `await import(${JSON.stringify(new URL(`../examples/${file}`, import.meta.url).href)});`);
    const result = spawnSync(process.execPath,
      ['--input-type=module', '--eval', [setup, ...imports].join('\n'), ...args],
      { encoding: 'utf8', env: { WEBHOOK_SECRET: secret } });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout, '');
    assert.equal(result.stderr, '');
  });
}

test('importing the examples works with a Worker process shim', () => {
  const files = Object.keys(demos).map((file) => new URL(`../examples/${file}`, import.meta.url).href);
  const script = `
    import { readFileSync } from 'node:fs';
    import { createContext, SourceTextModule } from 'node:vm';
    const context = createContext({ TextEncoder, process: { argv: ['worker', 'entry.js'] } });
    for (const file of ${JSON.stringify(files)}) {
      const module = new SourceTextModule(readFileSync(new URL(file), 'utf8'), {
        context,
        identifier: 'https://example.com/example.js',
        initializeImportMeta: (meta, module) => { meta.url = module.identifier; },
        importModuleDynamically: () => { throw new Error('Node builtins are unavailable'); },
      });
      await module.link(() => { throw new Error('Node builtins are unavailable'); });
      await module.evaluate();
    }`;
  const result = spawnSync(process.execPath,
    ['--experimental-vm-modules', '--no-warnings', '--input-type=module', '--eval', script],
    { encoding: 'utf8', env: { WEBHOOK_SECRET: secret } });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, '');
  assert.equal(result.stderr, '');
});

test('shared-secret.js can be loaded by CommonJS', { skip: !process.features.require_module }, () => {
  const path = fileURLToPath(new URL('../examples/shared-secret.js', import.meta.url));
  const script = `require(${JSON.stringify(path)});`;
  const result = spawnSync(process.execPath, ['--input-type=commonjs', '--eval', script, 'entry.js'],
    { encoding: 'utf8', env: { WEBHOOK_SECRET: secret } });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout, '');
  assert.equal(result.stderr, '');
});
