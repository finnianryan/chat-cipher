import assert from 'node:assert/strict';
import test from 'node:test';
import {
  CipherError,
  MAX_CIPHERTEXT_CHARS,
  decodeBase52,
  encodeBase52,
  randomBytes,
} from '../src/core';

test('Base52 encodes and decodes empty and zero-prefixed arrays losslessly', () => {
  assert.equal(encodeBase52(new Uint8Array(0)), '');
  assert.deepEqual(decodeBase52(''), new Uint8Array(0));

  const zeros = new Uint8Array([0, 0, 0]);
  const encodedZeros = encodeBase52(zeros);
  assert.equal(encodedZeros, 'AAA');
  assert.deepEqual(decodeBase52(encodedZeros), zeros);

  const prefixed = new Uint8Array([0, 0, 1, 255, 0, 42]);
  const encodedPrefixed = encodeBase52(prefixed);
  assert.match(encodedPrefixed, /^[A-Za-z]+$/);
  assert.deepEqual(decodeBase52(encodedPrefixed), prefixed);
});

test('Base52 round-trips random buffers, wrapped lines, and UTF-8 Chinese text', () => {
  for (let i = 0; i < 20; i++) {
    const sample = randomBytes(1 + i * 7);
    const encoded = encodeBase52(sample);
    assert.match(encoded, /^[A-Za-z]+$/);
    // Simulate SMS line-wrapping and spaces inside ciphertext
    const wrapped = encoded.replace(/(.{5})/g, '$1 ').replace(/(.{18})/g, '$1\r\n');
    assert.deepEqual(decodeBase52(`  ${wrapped}\n`), sample);
  }

  const utf8 = new TextEncoder().encode('你好，chat 密码编译器！🔐');
  assert.deepEqual(decodeBase52(encodeBase52(utf8)), utf8);
});

test('Base52 handles large buffers efficiently and rejects DoS-sized inputs', () => {
  const large = randomBytes(32 * 1024);
  const start = performance.now();
  const encoded = encodeBase52(large);
  const decoded = decodeBase52(encoded);
  const elapsedMs = performance.now() - start;

  assert.deepEqual(decoded, large);
  assert.ok(elapsedMs < 2000, `Expected fast chunked Base52, took ${elapsedMs.toFixed(1)}ms`);

  const oversized = 'B'.repeat(MAX_CIPHERTEXT_CHARS + 1);
  assert.throws(
    () => decodeBase52(oversized),
    (err: unknown) => err instanceof CipherError && err.code === 'INVALID_FORMAT'
  );
});

test('Base52 rejects non-letter characters with INVALID_FORMAT', () => {
  assert.throws(
    () => decodeBase52('AbCd123'),
    (err: unknown) => err instanceof CipherError && err.code === 'INVALID_FORMAT'
  );
  assert.throws(
    () => decodeBase52('AbCd!@#'),
    (err: unknown) => err instanceof CipherError && err.code === 'INVALID_FORMAT'
  );
});
