import { decodeBase52, encodeBase52 } from './base52';
import {
  CipherError,
  KEY_CHECKSUM_BYTES,
  KEY_TAG_BYTES,
  KeyEntry,
  MASTER_KEY_BYTES,
  MASTER_KEY_V2_BYTES,
  PROTOCOL_VERSION_V1,
  PROTOCOL_VERSION_V2,
  ProtocolVersion,
} from './types';

const TEXT_ENCODER = new TextEncoder();

export const PBKDF2_V1_ITERATIONS = 310_000;
export const PBKDF2_V2_ITERATIONS = 310_000;

// v1 domain constants (preserved for v1 backward-compatible decryption)
const MASTER_SALT_V1 = TEXT_ENCODER.encode('chat-cipher-master-kdf-v1');
const EPOCH_SALT_V1 = TEXT_ENCODER.encode('chat-cipher-epoch-v1');
const INFO_ENC_V1 = TEXT_ENCODER.encode('chat-enc-v1');
const INFO_MAC_V1 = TEXT_ENCODER.encode('chat-mac-v1');
const INFO_KEY_ID_V1 = TEXT_ENCODER.encode('chat-key-id-v1');

// v2 domain constants
const MASTER_SALT_V2 = TEXT_ENCODER.encode('chat-cipher-master-kdf-v2');
const RECIPIENT_KDF_V2_PREFIX = 'chat-cipher-recipient-kdf-v2:';
const KEY_CHECKSUM_V2_PREFIX = TEXT_ENCODER.encode('chat-key-v2:');
const EPOCH_SALT_V2 = TEXT_ENCODER.encode('chat-cipher-epoch-v2');
const INFO_ENC_V2 = TEXT_ENCODER.encode('chat-enc-v2');
const INFO_MAC_V2 = TEXT_ENCODER.encode('chat-mac-v2');
const INFO_KEY_ID_V2 = TEXT_ENCODER.encode('chat-key-id-v2');

// Shared recipient HKDF salt for random master keys (unchanged so raw keys stay compatible)
const RECIPIENT_SALT = TEXT_ENCODER.encode('chat-cipher-recipient-v1');

// Invisible zero-width and BiDi control characters frequently pasted from mobile contacts/chat apps
const INVISIBLE_FORMAT_CHARS = /[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/g;

// Standard FIPS 180-4 SHA-256 constants for synchronous 2-byte random-key checksum
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256Sync(data: Uint8Array): Uint8Array {
  const bitLen = data.length * 8;
  const paddedLen = Math.ceil((data.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(data);
  padded[data.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 =
        ((w[i - 15]! >>> 7) | (w[i - 15]! << 25)) ^
        ((w[i - 15]! >>> 18) | (w[i - 15]! << 14)) ^
        (w[i - 15]! >>> 3);
      const s1 =
        ((w[i - 2]! >>> 17) | (w[i - 2]! << 15)) ^
        ((w[i - 2]! >>> 19) | (w[i - 2]! << 13)) ^
        (w[i - 2]! >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i]! + w[i]!) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, h0, false);
  outView.setUint32(4, h1, false);
  outView.setUint32(8, h2, false);
  outView.setUint32(12, h3, false);
  outView.setUint32(16, h4, false);
  outView.setUint32(20, h5, false);
  outView.setUint32(24, h6, false);
  outView.setUint32(28, h7, false);
  return out;
}

function computeKeyChecksum(masterKey: Uint8Array): Uint8Array {
  const input = new Uint8Array(KEY_CHECKSUM_V2_PREFIX.length + masterKey.length);
  input.set(KEY_CHECKSUM_V2_PREFIX, 0);
  input.set(masterKey, KEY_CHECKSUM_V2_PREFIX.length);
  const digest = sha256Sync(input);
  const checksum = digest.slice(0, KEY_CHECKSUM_BYTES);
  zeroize(input);
  zeroize(digest);
  return checksum;
}

/**
 * Overwrite a sensitive byte buffer in place with zeros.
 */
export function zeroize(bytes?: Uint8Array | null): void {
  if (bytes) {
    bytes.fill(0);
  }
}

export function toArrayBufferBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  return copy;
}

function getSubtle(): SubtleCrypto {
  if (!globalThis.crypto?.subtle) {
    throw new Error('当前运行环境不支持 Web Crypto API (crypto.subtle)，请在 HTTPS、localhost 或本地 file:// 下打开');
  }
  return globalThis.crypto.subtle;
}

export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const buf = new Uint8Array(new ArrayBuffer(length));
  globalThis.crypto.getRandomValues(buf);
  return buf;
}

export function generateRandomMasterKey(): Uint8Array<ArrayBuffer> {
  return randomBytes(MASTER_KEY_BYTES);
}

/**
 * Encode a 256-bit MasterKey into a pure A-Za-z Base52 string with a 2-byte SHA-256 checksum (34 bytes total).
 */
export function encodeMasterKey(masterKey: Uint8Array): string {
  assertMasterKeyLength(masterKey);
  const checksum = computeKeyChecksum(masterKey);
  const combined = new Uint8Array(MASTER_KEY_V2_BYTES);
  combined.set(masterKey, 0);
  combined.set(checksum, MASTER_KEY_BYTES);
  try {
    return encodeBase52(combined);
  } finally {
    zeroize(combined);
    zeroize(checksum);
  }
}

export type MasterKeyInspection =
  | { status: 'valid'; key: Uint8Array<ArrayBuffer>; format: 'v2-checksummed' | 'v1-raw' }
  | { status: 'corrupted-key'; message: string }
  | { status: 'not-key' };

/**
 * Inspect whether a user input string is a valid Base52 master key (v2 34B checksummed or legacy v1 32B),
 * a corrupted 34B key (checksum mismatch), or a non-key (passphrase).
 */
export function inspectMasterKeyInput(input: string): MasterKeyInspection {
  const cleaned = input.replace(/\s+/g, '');
  if (cleaned.length === 0 || !/^[A-Za-z]+$/.test(cleaned)) {
    return { status: 'not-key' };
  }

  let bytes: Uint8Array;
  try {
    bytes = decodeBase52(cleaned);
  } catch {
    return { status: 'not-key' };
  }

  if (bytes.length === MASTER_KEY_V2_BYTES) {
    const rawKey = bytes.subarray(0, MASTER_KEY_BYTES);
    const providedChecksum = bytes.subarray(MASTER_KEY_BYTES, MASTER_KEY_V2_BYTES);
    const expectedChecksum = computeKeyChecksum(rawKey);
    const matches = constantTimeEqual(providedChecksum, expectedChecksum);
    zeroize(expectedChecksum);

    if (!matches) {
      zeroize(bytes);
      return {
        status: 'corrupted-key',
        message: '随机密钥校验和失败：请检查是否漏字、错字或多余字符',
      };
    }

    const key = toArrayBufferBytes(rawKey);
    zeroize(bytes);
    return { status: 'valid', key, format: 'v2-checksummed' };
  }

  if (bytes.length === MASTER_KEY_BYTES) {
    const key = toArrayBufferBytes(bytes);
    zeroize(bytes);
    return { status: 'valid', key, format: 'v1-raw' };
  }

  zeroize(bytes);
  return { status: 'not-key' };
}

/**
 * Decode a pure A-Za-z Base52 master key (supports v2 34B checksummed and legacy v1 32B keys).
 */
export function decodeMasterKey(base52Key: string): Uint8Array<ArrayBuffer> {
  const bytes = decodeBase52(base52Key);
  if (bytes.length === MASTER_KEY_V2_BYTES) {
    const rawKey = bytes.subarray(0, MASTER_KEY_BYTES);
    const providedChecksum = bytes.subarray(MASTER_KEY_BYTES, MASTER_KEY_V2_BYTES);
    const expectedChecksum = computeKeyChecksum(rawKey);
    const matches = constantTimeEqual(providedChecksum, expectedChecksum);
    zeroize(expectedChecksum);

    if (!matches) {
      zeroize(bytes);
      throw new CipherError(
        'INVALID_KEY',
        '随机密钥校验和失败：请检查是否漏字、错字或多余字符'
      );
    }

    const key = toArrayBufferBytes(rawKey);
    zeroize(bytes);
    return key;
  }

  if (bytes.length === MASTER_KEY_BYTES) {
    const key = toArrayBufferBytes(bytes);
    zeroize(bytes);
    return key;
  }

  const actualLength = bytes.length;
  zeroize(bytes);
  throw new CipherError(
    'INVALID_KEY',
    `主密钥长度无效：期望 ${MASTER_KEY_V2_BYTES} 字节（v2 带校验）或 ${MASTER_KEY_BYTES} 字节（v1），实际为 ${actualLength} 字节`
  );
}

export function assertMasterKeyLength(masterKey: Uint8Array): void {
  if (masterKey.length !== MASTER_KEY_BYTES) {
    throw new CipherError(
      'INVALID_KEY',
      `主密钥必须为 ${MASTER_KEY_BYTES} 字节（256-bit），当前为 ${masterKey.length} 字节`
    );
  }
}

async function runPbkdf2(
  passphrase: string,
  salt: Uint8Array<ArrayBuffer>,
  hash: 'SHA-256' | 'SHA-512',
  iterations: number
): Promise<Uint8Array<ArrayBuffer>> {
  if (passphrase.length === 0) {
    throw new CipherError('INVALID_KEY', '口令不能为空');
  }
  const subtle = getSubtle();
  const passBytes = TEXT_ENCODER.encode(passphrase);
  try {
    const baseKey = await subtle.importKey(
      'raw',
      passBytes,
      'PBKDF2',
      false,
      ['deriveBits']
    );

    const bits = await subtle.deriveBits(
      {
        name: 'PBKDF2',
        hash,
        salt,
        iterations,
      },
      baseKey,
      MASTER_KEY_BYTES * 8
    );

    return new Uint8Array(bits);
  } finally {
    zeroize(passBytes);
  }
}

/**
 * Legacy v1 passphrase KDF (PBKDF2-HMAC-SHA256 with static salt).
 * Preserved solely for decrypting historical v1 ciphertexts and v1 encrypted keychains.
 */
export async function deriveMasterKeyFromPassphraseV1(
  passphrase: string
): Promise<Uint8Array<ArrayBuffer>> {
  return runPbkdf2(
    passphrase,
    toArrayBufferBytes(MASTER_SALT_V1),
    'SHA-256',
    PBKDF2_V1_ITERATIONS
  );
}

/**
 * Derive a 256-bit MasterKey from a user passphrase (defaults to v2 PBKDF2-HMAC-SHA512).
 */
export async function deriveMasterKeyFromPassphrase(
  passphrase: string,
  version: ProtocolVersion = PROTOCOL_VERSION_V2
): Promise<Uint8Array<ArrayBuffer>> {
  if (version === PROTOCOL_VERSION_V1) {
    return deriveMasterKeyFromPassphraseV1(passphrase);
  }
  return runPbkdf2(
    passphrase,
    toArrayBufferBytes(MASTER_SALT_V2),
    'SHA-512',
    PBKDF2_V2_ITERATIONS
  );
}

/**
 * Normalize and validate a recipient name used for cryptographic binding.
 * Strips invisible zero-width and BiDi control characters commonly attached on mobile copy/paste.
 */
export function normalizeRecipientName(recipientName: string): string {
  const normalized = recipientName
    .replace(INVISIBLE_FORMAT_CHARS, '')
    .trim()
    .normalize('NFC');
  if (normalized.length === 0) {
    throw new CipherError('INVALID_KEY', '请填写接收人名字');
  }
  return normalized;
}

/**
 * Try decoding a Base52 master key; returns null if input is not a valid Base52 key.
 */
export function tryDecodeMasterKey(input: string): Uint8Array<ArrayBuffer> | null {
  const inspected = inspectMasterKeyInput(input);
  return inspected.status === 'valid' ? inspected.key : null;
}

/**
 * Cryptographically bind a 256-bit base MasterKey to a recipient name via HKDF-SHA256.
 * Different recipient names derive completely isolated keys even with the same secret.
 */
export async function bindMasterKeyToRecipient(
  baseMasterKey: Uint8Array,
  recipientName: string
): Promise<Uint8Array<ArrayBuffer>> {
  assertMasterKeyLength(baseMasterKey);
  const recipient = normalizeRecipientName(recipientName);
  const subtle = getSubtle();
  const keyCopy = toArrayBufferBytes(baseMasterKey);

  try {
    const hkdfKey = await subtle.importKey(
      'raw',
      keyCopy,
      'HKDF',
      false,
      ['deriveBits']
    );

    const boundBits = await subtle.deriveBits(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: toArrayBufferBytes(RECIPIENT_SALT),
        info: TEXT_ENCODER.encode(recipient),
      },
      hkdfKey,
      MASTER_KEY_BYTES * 8
    );

    return new Uint8Array(boundBits);
  } finally {
    zeroize(keyCopy);
  }
}

/**
 * Derive a recipient-bound 256-bit MasterKey from a passphrase.
 * - v2: binds normalized recipientName directly into the PBKDF2-HMAC-SHA512 salt (blocks cross-recipient rainbow tables).
 * - v1: legacy PBKDF2-HMAC-SHA256 followed by HKDF recipient binding.
 */
export async function deriveRecipientMasterKeyFromPassphrase(
  recipientName: string,
  passphrase: string,
  version: ProtocolVersion = PROTOCOL_VERSION_V2
): Promise<Uint8Array<ArrayBuffer>> {
  const recipient = normalizeRecipientName(recipientName);
  if (version === PROTOCOL_VERSION_V1) {
    const baseKey = await deriveMasterKeyFromPassphraseV1(passphrase);
    try {
      return await bindMasterKeyToRecipient(baseKey, recipient);
    } finally {
      zeroize(baseKey);
    }
  }

  const recipientSalt = toArrayBufferBytes(
    TEXT_ENCODER.encode(RECIPIENT_KDF_V2_PREFIX + recipient)
  );
  return runPbkdf2(passphrase, recipientSalt, 'SHA-512', PBKDF2_V2_ITERATIONS);
}

export interface SenderCredentials {
  recipient: string;
  effectiveMasterKey: Uint8Array<ArrayBuffer>;
  generatedKeyBase52?: string;
  mode: 'generated-key' | 'raw-key' | 'passphrase';
}

/**
 * Resolve sender encryption credentials from (recipientName, optional passphrase/key).
 * When secretInput is empty, automatically generates a 256-bit checksummed Base52 random key.
 */
export async function resolveSenderCredentials(
  recipientName: string,
  secretInput = '',
  version: ProtocolVersion = PROTOCOL_VERSION_V2
): Promise<SenderCredentials> {
  const recipient = normalizeRecipientName(recipientName);
  const trimmed = secretInput.trim();

  if (trimmed.length === 0) {
    const rawKey = generateRandomMasterKey();
    try {
      const generatedKeyBase52 = encodeMasterKey(rawKey);
      const effectiveMasterKey = await bindMasterKeyToRecipient(rawKey, recipient);
      return {
        recipient,
        effectiveMasterKey,
        generatedKeyBase52,
        mode: 'generated-key',
      };
    } finally {
      zeroize(rawKey);
    }
  }

  const inspected = inspectMasterKeyInput(trimmed);
  if (inspected.status === 'corrupted-key') {
    throw new CipherError('INVALID_KEY', inspected.message);
  }
  if (inspected.status === 'valid') {
    try {
      const effectiveMasterKey = await bindMasterKeyToRecipient(inspected.key, recipient);
      return {
        recipient,
        effectiveMasterKey,
        mode: 'raw-key',
      };
    } finally {
      zeroize(inspected.key);
    }
  }

  const effectiveMasterKey = await deriveRecipientMasterKeyFromPassphrase(
    recipient,
    secretInput,
    version
  );
  return {
    recipient,
    effectiveMasterKey,
    mode: 'passphrase',
  };
}

/**
 * Resolve candidate decryption keys from (recipientName, passphrase or Base52 key).
 * Note: For optimal performance (skipping redundant PBKDF2 when a random key is used),
 * prefer `decryptWithRecipientSecret` in cipher.ts.
 */
export async function resolveRecipientCandidateKeys(
  recipientName: string,
  secretInput: string,
  version: ProtocolVersion = PROTOCOL_VERSION_V2
): Promise<KeyEntry[]> {
  const recipient = normalizeRecipientName(recipientName);
  if (secretInput.trim().length === 0) {
    throw new CipherError('INVALID_KEY', '请填写口令或密钥');
  }

  const candidates: KeyEntry[] = [];
  const inspected = inspectMasterKeyInput(secretInput);
  if (inspected.status === 'corrupted-key') {
    throw new CipherError('INVALID_KEY', inspected.message);
  }
  if (inspected.status === 'valid') {
    try {
      candidates.push({
        label: recipient,
        masterKey: await bindMasterKeyToRecipient(inspected.key, recipient),
      });
    } finally {
      zeroize(inspected.key);
    }
  }

  candidates.push({
    label: recipient,
    masterKey: await deriveRecipientMasterKeyFromPassphrase(recipient, secretInput, version),
  });

  return candidates;
}

export interface DerivedMessageKeys {
  encKey: CryptoKey;
  macKey: CryptoKey;
  keyTag: Uint8Array<ArrayBuffer>;
}

/**
 * Level 1 & Level 2 HKDF-SHA256 derivation:
 *   MasterKey -> EpochKey(epoch) -> (K_enc, K_mac, KeyTag) bound to per-message Nonce.
 */
export async function deriveMessageKeys(
  masterKey: Uint8Array,
  epoch: number,
  nonce: Uint8Array,
  version: ProtocolVersion = PROTOCOL_VERSION_V2
): Promise<DerivedMessageKeys> {
  assertMasterKeyLength(masterKey);
  const subtle = getSubtle();
  const isV1 = version === PROTOCOL_VERSION_V1;

  const masterCopy = toArrayBufferBytes(masterKey);
  let epochKeyView: Uint8Array | null = null;

  try {
    // Level 1: Epoch rolling key
    const masterHkdfKey = await subtle.importKey(
      'raw',
      masterCopy,
      'HKDF',
      false,
      ['deriveBits']
    );

    const epochInfo = new Uint8Array(new ArrayBuffer(4));
    new DataView(epochInfo.buffer).setUint32(0, epoch >>> 0, false);

    const epochKeyBits = await subtle.deriveBits(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: toArrayBufferBytes(isV1 ? EPOCH_SALT_V1 : EPOCH_SALT_V2),
        info: epochInfo,
      },
      masterHkdfKey,
      256
    );
    epochKeyView = new Uint8Array(epochKeyBits);

    // Level 2: Per-message isolated subkeys bound to Nonce
    const epochHkdfKey = await subtle.importKey(
      'raw',
      epochKeyBits,
      'HKDF',
      false,
      ['deriveBits', 'deriveKey']
    );

    const nonceBuf = toArrayBufferBytes(nonce);

    const [encKey, macKey, keyTagBits] = await Promise.all([
      subtle.deriveKey(
        {
          name: 'HKDF',
          hash: 'SHA-256',
          salt: nonceBuf,
          info: toArrayBufferBytes(isV1 ? INFO_ENC_V1 : INFO_ENC_V2),
        },
        epochHkdfKey,
        { name: 'AES-CTR', length: 256 },
        false,
        ['encrypt', 'decrypt']
      ),
      subtle.deriveKey(
        {
          name: 'HKDF',
          hash: 'SHA-256',
          salt: nonceBuf,
          info: toArrayBufferBytes(isV1 ? INFO_MAC_V1 : INFO_MAC_V2),
        },
        epochHkdfKey,
        { name: 'HMAC', hash: 'SHA-256', length: 256 },
        false,
        ['sign', 'verify']
      ),
      subtle.deriveBits(
        {
          name: 'HKDF',
          hash: 'SHA-256',
          salt: nonceBuf,
          info: toArrayBufferBytes(isV1 ? INFO_KEY_ID_V1 : INFO_KEY_ID_V2),
        },
        epochHkdfKey,
        KEY_TAG_BYTES * 8
      ),
    ]);

    return {
      encKey,
      macKey,
      keyTag: new Uint8Array(keyTagBits),
    };
  } finally {
    zeroize(masterCopy);
    zeroize(epochKeyView);
  }
}

/**
 * Constant-time byte array comparison to prevent timing side-channels.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}
