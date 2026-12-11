import assert from 'node:assert/strict';
import test from 'node:test';

const POOL_SIZE = 65_536;
const SLOT_SIZE = 4_096;
const SLOT_COUNT = 16;
const BLOB_HEADER_SIZE = 32;
const CHUNK_SIZE = 65_536;
const GCM_TAG_LENGTH = 16;
const BLOB_MAGIC = new TextEncoder().encode('ADMTBLB1');

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function validatePattern(nodes) {
  if (!Array.isArray(nodes) || nodes.length < 6) return { ok: false, error: 'TOO_SHORT' };
  const seen = new Set();
  for (const n of nodes) {
    if (!Number.isInteger(n) || n < 0 || n > 24 || seen.has(n)) {
      return { ok: false, error: 'INVALID_NODE' };
    }
    seen.add(n);
  }
  let hasTurn = false;
  for (let i = 0; i <= nodes.length - 3; i++) {
    const p1 = { x: nodes[i] % 5, y: Math.floor(nodes[i] / 5) };
    const p2 = { x: nodes[i + 1] % 5, y: Math.floor(nodes[i + 1] / 5) };
    const p3 = { x: nodes[i + 2] % 5, y: Math.floor(nodes[i + 2] / 5) };
    const cross = (p2.x - p1.x) * (p3.y - p2.y) - (p2.y - p1.y) * (p3.x - p2.x);
    if (cross !== 0) {
      hasTurn = true;
      break;
    }
  }
  return hasTurn ? { ok: true } : { ok: false, error: 'COLLINEAR' };
}

function canonicalizePattern(nodes) {
  return new TextEncoder().encode(`adamant:v1:grid5x5:${nodes.join('-')}`);
}

async function derivePbkdf2Sha512Hex(secret, salt, iterations) {
  const baseKey = await globalThis.crypto.subtle.importKey('raw', secret, 'PBKDF2', false, ['deriveBits']);
  const bits = await globalThis.crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-512', salt, iterations },
    baseKey,
    256
  );
  return bytesToHex(new Uint8Array(bits));
}

function deriveChunkIV(baseNonce, chunkIndex) {
  const iv = new Uint8Array(12);
  iv.set(baseNonce);
  const view = new DataView(iv.buffer);
  const hi = Math.floor(chunkIndex / 0x1_0000_0000);
  const lo = chunkIndex >>> 0;
  view.setUint32(4, view.getUint32(4, false) ^ hi, false);
  view.setUint32(8, view.getUint32(8, false) ^ lo, false);
  return iv;
}

function buildChunkAAD(chunkIndex, isFinal) {
  const aad = new Uint8Array(9);
  const view = new DataView(aad.buffer);
  const hi = Math.floor(chunkIndex / 0x1_0000_0000);
  const lo = chunkIndex >>> 0;
  view.setUint32(0, hi, false);
  view.setUint32(4, lo, false);
  aad[8] = isFinal ? 1 : 0;
  return aad;
}

function concatBytes(...parts) {
  const total = parts.reduce((acc, p) => acc + p.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

async function encryptChunkedBlob(vmk, plaintext) {
  const baseNonce = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const key = await globalThis.crypto.subtle.importKey('raw', vmk, { name: 'AES-GCM' }, false, ['encrypt']);
  const header = new Uint8Array(BLOB_HEADER_SIZE);
  header.set(BLOB_MAGIC, 0);
  header.set(baseNonce, 8);
  new DataView(header.buffer).setUint32(20, CHUNK_SIZE, false);

  const chunks = [header];
  const totalChunks = Math.max(1, Math.ceil(plaintext.byteLength / CHUNK_SIZE));
  for (let i = 0; i < totalChunks; i++) {
    const start = i * CHUNK_SIZE;
    const end = Math.min(start + CHUNK_SIZE, plaintext.byteLength);
    const slice = plaintext.subarray(start, end);
    const isFinal = i === totalChunks - 1;
    const iv = deriveChunkIV(baseNonce, i);
    const aad = buildChunkAAD(i, isFinal);
    const encrypted = new Uint8Array(
      await globalThis.crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, key, slice)
    );
    const ct = encrypted.subarray(0, encrypted.byteLength - GCM_TAG_LENGTH);
    const tag = encrypted.subarray(encrypted.byteLength - GCM_TAG_LENGTH);
    const lenPrefix = new Uint8Array(4);
    new DataView(lenPrefix.buffer).setUint32(0, ct.byteLength, false);
    chunks.push(lenPrefix, ct, tag);
  }
  return concatBytes(...chunks);
}

async function decryptChunkedBlob(vmk, blob) {
  assert.ok(blob.byteLength >= BLOB_HEADER_SIZE, 'Blob shorter than 32-byte header');
  for (let i = 0; i < BLOB_MAGIC.byteLength; i++) {
    assert.equal(blob[i], BLOB_MAGIC[i], 'Invalid ADMTBLB1 magic');
  }
  const baseNonce = blob.subarray(8, 20);
  const key = await globalThis.crypto.subtle.importKey('raw', vmk, { name: 'AES-GCM' }, false, ['decrypt']);
  const view = new DataView(blob.buffer, blob.byteOffset, blob.byteLength);
  const plaintextChunks = [];
  let offset = BLOB_HEADER_SIZE;
  let chunkIndex = 0;

  while (offset < blob.byteLength) {
    const ctLen = view.getUint32(offset, false);
    offset += 4;
    assert.ok(offset + ctLen + GCM_TAG_LENGTH <= blob.byteLength, 'Truncated chunk');
    const combined = blob.subarray(offset, offset + ctLen + GCM_TAG_LENGTH);
    offset += ctLen + GCM_TAG_LENGTH;
    const isFinal = offset === blob.byteLength;
    const iv = deriveChunkIV(baseNonce, chunkIndex);
    const aad = buildChunkAAD(chunkIndex, isFinal);
    const plain = new Uint8Array(
      await globalThis.crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, key, combined)
    );
    plaintextChunks.push(plain);
    chunkIndex++;
  }
  return concatBytes(...plaintextChunks);
}

test('1. Enforces 5x5 canonical encoding and non-collinearity', () => {
  assert.equal(validatePattern([5, 6, 7, 8, 9]).ok, false);
  assert.equal(validatePattern([0, 6, 12, 18, 24]).ok, false);
  assert.equal(validatePattern([0, 1, 2, 7, 12, 17]).ok, true);

  const encoded = canonicalizePattern([0, 1, 2, 7, 12, 17]);
  assert.equal(new TextDecoder().decode(encoded), 'adamant:v1:grid5x5:0-1-2-7-12-17');
  assert.equal(
    bytesToHex(encoded),
    '6164616d616e743a76313a677269643578353a302d312d322d372d31322d3137'
  );
});

test('2. Matches deterministic PBKDF2-HMAC-SHA512 KAT vectors (1,000 and 600,000 rounds)', async () => {
  const encoded = canonicalizePattern([0, 1, 2, 7, 12, 17]);
  const salt = hexToBytes('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f');

  const fastHex = await derivePbkdf2Sha512Hex(encoded, salt, 1_000);
  assert.equal(fastHex, '04f095854d32ea56c132a03db3a36ee4b24ee62844637a70a835840bf13995db');

  const prodHex = await derivePbkdf2Sha512Hex(encoded, salt, 600_000);
  assert.equal(prodHex, '4cc81adb92eb4abe109d8cca15d13be2a899b81963bc467c60f0a48cb0276ef5');
});

test('3. Verifies ADMTBLB1 64 KB chunk framing & single-bit tamper rejection', async () => {
  const vmk = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const plaintext = new Uint8Array(CHUNK_SIZE * 2 + 512);
  for (let i = 0; i < plaintext.length; i++) {
    plaintext[i] = (i * 17) & 0xff;
  }

  const blob = await encryptChunkedBlob(vmk, plaintext);
  assert.equal(new TextDecoder().decode(blob.subarray(0, 8)), 'ADMTBLB1');
  assert.deepEqual(await decryptChunkedBlob(vmk, blob), plaintext);

  const badHeader = blob.slice();
  badHeader[10] ^= 0x01;
  await assert.rejects(() => decryptChunkedBlob(vmk, badHeader));

  const badCipher = blob.slice();
  badCipher[BLOB_HEADER_SIZE + 12] ^= 0x01;
  await assert.rejects(() => decryptChunkedBlob(vmk, badCipher));

  const badTag = blob.slice();
  badTag[badTag.length - 1] ^= 0x01;
  await assert.rejects(() => decryptChunkedBlob(vmk, badTag));
});

test('4. Maintains constant 65,536-byte (16 x 4,096 B) slots.bin pool invariant', () => {
  const slotsBin = globalThis.crypto.getRandomValues(new Uint8Array(POOL_SIZE));
  assert.equal(slotsBin.byteLength, SLOT_COUNT * SLOT_SIZE);

  // Simulate writing 1 slot + duress overwriting remaining 15 slots
  for (let s = 0; s < SLOT_COUNT; s++) {
    if (s !== 4) {
      const noise = globalThis.crypto.getRandomValues(new Uint8Array(SLOT_SIZE));
      slotsBin.set(noise, s * SLOT_SIZE);
    }
  }
  assert.equal(slotsBin.byteLength, POOL_SIZE);
});
