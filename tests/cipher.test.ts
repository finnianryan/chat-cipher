import assert from 'node:assert/strict';
import test from 'node:test';
import {
  CipherError,
  PROTOCOL_VERSION_V1,
  PROTOCOL_VERSION_V2,
  V2_HEADER_BYTES,
  decodeBase52,
  decodeMasterKey,
  decryptMessage,
  decryptWithRecipientSecret,
  deriveMasterKeyFromPassphrase,
  encodeBase52,
  encodeMasterKey,
  encryptMessage,
  generateRandomMasterKey,
  parseTtlString,
  peekPacketVersion,
  resolveRecipientCandidateKeys,
  resolveSenderCredentials,
} from '../src/core';

test('encrypts and decrypts UTF-8 text into pure A-Za-z letters (v2 default)', async () => {
  const key = generateRandomMasterKey();
  const plaintext = '晚上8点老地方见，别迟到！🚀 Hello_123';

  const ciphertext = await encryptMessage(plaintext, key, { ttlSeconds: 3600 });
  assert.match(ciphertext, /^[A-Za-z]+$/);
  assert.equal(peekPacketVersion(ciphertext), PROTOCOL_VERSION_V2);

  const result = await decryptMessage(ciphertext, key);
  assert.equal(result.plaintext, plaintext);
  assert.equal(result.version, PROTOCOL_VERSION_V2);
  assert.ok(result.expireAt > 0);
});

test('v2 hides short message length with 16-byte padding and encrypts ExpireAt', async () => {
  const key = generateRandomMasterKey();
  const sendTime = 1_760_021_880;
  const c1 = await encryptMessage('OK', key, { nowSeconds: sendTime, ttlSeconds: 3600 });
  const c2 = await encryptMessage('好的', key, { nowSeconds: sendTime, ttlSeconds: 3600 });
  const c3 = await encryptMessage('12345678901', key, { nowSeconds: sendTime, ttlSeconds: 3600 });

  // All three payloads (+4B ExpireAt) are <= 15 bytes -> padded to exact 16-byte block!
  const p1 = decodeBase52(c1);
  const p2 = decodeBase52(c2);
  const p3 = decodeBase52(c3);
  assert.equal(p1.length, V2_HEADER_BYTES + 16 + 16);
  assert.equal(p2.length, p1.length);
  assert.equal(p3.length, p1.length);

  // Confirm raw ExpireAt big-endian bytes do NOT appear in the 21-byte plaintext header
  const expireAt = sendTime + 3600;
  const expireBytes = new Uint8Array(4);
  new DataView(expireBytes.buffer).setUint32(0, expireAt, false);
  const header = p1.subarray(0, V2_HEADER_BYTES);
  const headerHex = Buffer.from(header).toString('hex');
  const expireHex = Buffer.from(expireBytes).toString('hex');
  assert.equal(headerHex.includes(expireHex), false);
});

test('produces completely different ciphertexts for identical plaintext', async () => {
  const key = generateRandomMasterKey();
  const c1 = await encryptMessage('好的', key);
  const c2 = await encryptMessage('好的', key);
  assert.notEqual(c1, c2);
});

test('distinguishes KEY_MISMATCH from INTEGRITY_FAILED accurately', async () => {
  const keyA = generateRandomMasterKey();
  const keyB = generateRandomMasterKey();
  const ciphertext = await encryptMessage('测试完整性校验与密钥区分', keyA);

  await assert.rejects(
    () => decryptMessage(ciphertext, keyB),
    (err: unknown) => err instanceof CipherError && err.code === 'KEY_MISMATCH'
  );

  const lastChar = ciphertext[ciphertext.length - 1]!;
  const replacement = lastChar === 'A' ? 'B' : 'A';
  const tampered = ciphertext.slice(0, -1) + replacement;

  await assert.rejects(
    () => decryptMessage(tampered, keyA),
    (err: unknown) => err instanceof CipherError && err.code === 'INTEGRITY_FAILED'
  );
});

test('enforces authenticated TTL expiration and rejects TTL overflow / invalid numbers', async () => {
  const key = generateRandomMasterKey();
  const sendTime = 1_760_021_880;
  const ciphertext = await encryptMessage('跨小时边界测试', key, {
    nowSeconds: sendTime,
    ttlSeconds: 3600,
    epochSeconds: 3600,
  });

  const okResult = await decryptMessage(ciphertext, key, {
    nowSeconds: sendTime + 600,
  });
  assert.equal(okResult.plaintext, '跨小时边界测试');

  await assert.rejects(
    () => decryptMessage(ciphertext, key, { nowSeconds: sendTime + 3601 }),
    (err: unknown) => err instanceof CipherError && err.code === 'MESSAGE_EXPIRED'
  );

  // TTL 32-bit overflow must be rejected instead of wrapping around
  await assert.rejects(
    () => encryptMessage('overflow', key, { nowSeconds: sendTime, ttlSeconds: 30_000 * 86400 }),
    (err: unknown) => err instanceof CipherError && err.code === 'INVALID_FORMAT'
  );
  await assert.rejects(
    () => encryptMessage('nan', key, { ttlSeconds: Number.NaN }),
    (err: unknown) => err instanceof CipherError && err.code === 'INVALID_FORMAT'
  );
  assert.throws(
    () => parseTtlString('999999999999999999999d'),
    (err: unknown) => err instanceof CipherError && err.code === 'INVALID_FORMAT'
  );
});

test('rejects unknown flag bits in packet header', async () => {
  const key = generateRandomMasterKey();
  const ciphertext = await encryptMessage('flag test', key);
  const packet = decodeBase52(ciphertext);
  packet[0] = (packet[0]! | 0x04) & 0xff; // set unknown reserved flag bit
  const mutated = encodeBase52(packet);

  await assert.rejects(
    () => decryptMessage(mutated, key),
    (err: unknown) => err instanceof CipherError && err.code === 'UNSUPPORTED_VERSION'
  );
});

test('maintains full backward compatibility with legacy v1 ciphertexts', async () => {
  // 1. v1 random key
  const rawKey = generateRandomMasterKey();
  const legacyRawBase52 = encodeBase52(rawKey); // 32B legacy key without checksum
  assert.deepEqual(decodeMasterKey(legacyRawBase52), rawKey);

  const v1Ciphertext = await encryptMessage('历史 v1 随机密钥消息', rawKey, {
    protocolVersion: PROTOCOL_VERSION_V1,
    ttlSeconds: 3600,
  });
  assert.equal(peekPacketVersion(v1Ciphertext), PROTOCOL_VERSION_V1);
  const decV1 = await decryptMessage(v1Ciphertext, rawKey);
  assert.equal(decV1.version, PROTOCOL_VERSION_V1);
  assert.equal(decV1.plaintext, '历史 v1 随机密钥消息');

  // 2. v1 recipient-bound passphrase decrypted via decryptWithRecipientSecret
  const v1Creds = await resolveSenderCredentials('老张', '旧口令123', PROTOCOL_VERSION_V1);
  const v1PassCipher = await encryptMessage('历史 v1 口令消息', v1Creds.effectiveMasterKey, {
    protocolVersion: PROTOCOL_VERSION_V1,
  });
  const decV1Pass = await decryptWithRecipientSecret(v1PassCipher, '老张', '旧口令123');
  assert.equal(decV1Pass.version, PROTOCOL_VERSION_V1);
  assert.equal(decV1Pass.plaintext, '历史 v1 口令消息');
});

test('automatically matches sender from multi-contact keyring via KeyTag', async () => {
  const aliceKey = generateRandomMasterKey();
  const bobKey = generateRandomMasterKey();
  const charlieKey = generateRandomMasterKey();

  const ciphertext = await encryptMessage('这是 Bob 发来的加密短信', bobKey);

  const result = await decryptMessage(ciphertext, [
    { label: 'Alice', masterKey: aliceKey },
    { label: 'Bob', masterKey: bobKey },
    { label: 'Charlie', masterKey: charlieKey },
  ]);

  assert.equal(result.keyLabel, 'Bob');
  assert.equal(result.plaintext, '这是 Bob 发来的加密短信');
});

test('34B checksummed Base52 master key detects typos and blocks silent passphrase fallback', async () => {
  const k1 = await deriveMasterKeyFromPassphrase('周三老地方见');
  const k2 = await deriveMasterKeyFromPassphrase('周三老地方见');
  assert.deepEqual(k1, k2);

  const encoded = encodeMasterKey(k1);
  assert.match(encoded, /^[A-Za-z]+$/);
  assert.equal(decodeBase52(encoded).length, 34);
  assert.deepEqual(decodeMasterKey(encoded), k1);

  // Flip a character inside the 34-byte checksummed key -> must throw INVALID_KEY (no silent fallback!)
  const idx = Math.floor(encoded.length / 2);
  const flippedChar = encoded[idx] === 'A' ? 'B' : 'A';
  const corruptedKey = encoded.slice(0, idx) + flippedChar + encoded.slice(idx + 1);

  assert.throws(
    () => decodeMasterKey(corruptedKey),
    (err: unknown) => err instanceof CipherError && err.code === 'INVALID_KEY'
  );
  await assert.rejects(
    () => resolveSenderCredentials('Alice', corruptedKey),
    (err: unknown) => err instanceof CipherError && err.code === 'INVALID_KEY'
  );

  assert.equal(parseTtlString('1h'), 3600);
  assert.equal(parseTtlString('15m'), 900);
  assert.equal(parseTtlString('0'), 0);
});

test('recipient binding handles zero-width chars, lazy random-key decryption, and rejects mismatch', async () => {
  // 1. Passphrase bound to recipient (including invisible iOS BiDi/zero-width marks)
  const senderPass = await resolveSenderCredentials('小明', '周三晚上八点');
  assert.equal(senderPass.mode, 'passphrase');
  assert.equal(senderPass.generatedKeyBase52, undefined);

  const c1 = await encryptMessage('带好资料', senderPass.effectiveMasterKey, { ttlSeconds: 3600 });
  const dec1 = await decryptWithRecipientSecret(c1, '\u200E小明\u200B', '周三晚上八点');
  assert.equal(dec1.plaintext, '带好资料');
  assert.equal(dec1.keyLabel, '小明');

  // Wrong recipient name with same passphrase -> KEY_MISMATCH
  await assert.rejects(
    () => decryptWithRecipientSecret(c1, '小红', '周三晚上八点'),
    (err: unknown) => err instanceof CipherError && err.code === 'KEY_MISMATCH'
  );

  // 2. Empty secret -> auto-generated 34B checksummed Base52 random key
  const senderAuto = await resolveSenderCredentials('Alice', '');
  assert.equal(senderAuto.mode, 'generated-key');
  assert.ok(senderAuto.generatedKeyBase52);
  assert.match(senderAuto.generatedKeyBase52, /^[A-Za-z]+$/);

  const c2 = await encryptMessage('自动生成密钥测试', senderAuto.effectiveMasterKey);
  const startLazy = performance.now();
  const dec2 = await decryptWithRecipientSecret(c2, 'Alice', senderAuto.generatedKeyBase52);
  const lazyMs = performance.now() - startLazy;
  assert.equal(dec2.plaintext, '自动生成密钥测试');
  // Confirm lazy path skipped 310k PBKDF2
  assert.ok(lazyMs < 50, `Expected fast random-key decryption without PBKDF2, took ${lazyMs.toFixed(1)}ms`);

  // Legacy helper still works
  const dec2Legacy = await decryptMessage(
    c2,
    await resolveRecipientCandidateKeys('Alice', senderAuto.generatedKeyBase52)
  );
  assert.equal(dec2Legacy.plaintext, '自动生成密钥测试');

  // Wrong recipient name with same auto-generated key -> KEY_MISMATCH
  await assert.rejects(
    () => decryptWithRecipientSecret(c2, 'Bob', senderAuto.generatedKeyBase52!),
    (err: unknown) => err instanceof CipherError && err.code === 'KEY_MISMATCH'
  );

  // 3. Sender reuses previously generated Base52 key
  const senderReuse = await resolveSenderCredentials('Alice', senderAuto.generatedKeyBase52);
  assert.equal(senderReuse.mode, 'raw-key');
  const c3 = await encryptMessage('复用随机密钥发送第二条', senderReuse.effectiveMasterKey);
  const dec3 = await decryptWithRecipientSecret(c3, 'Alice', senderAuto.generatedKeyBase52);
  assert.equal(dec3.plaintext, '复用随机密钥发送第二条');
});
