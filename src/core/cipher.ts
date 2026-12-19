import { decodeBase52, encodeBase52 } from './base52';
import {
  assertMasterKeyLength,
  bindMasterKeyToRecipient,
  constantTimeEqual,
  deriveMessageKeys,
  deriveRecipientMasterKeyFromPassphrase,
  inspectMasterKeyInput,
  normalizeRecipientName,
  randomBytes,
  toArrayBufferBytes,
  zeroize,
} from './kdf';
import {
  CipherError,
  DEFAULT_EPOCH_SECONDS,
  DecryptOptions,
  DecryptResult,
  EncryptOptions,
  FLAG_HAS_TTL,
  KNOWN_FLAGS_MASK,
  MAC_BYTES,
  MAX_PLAINTEXT_BYTES,
  MAX_UINT32,
  NONCE_BYTES,
  PADDING_BLOCK_BYTES,
  PROTOCOL_VERSION_V1,
  PROTOCOL_VERSION_V2,
  ProtocolVersion,
  V1_HEADER_BYTES,
  V1_MIN_PACKET_BYTES,
  V2_HEADER_BYTES,
  V2_MIN_PACKET_BYTES,
  KeyEntry,
} from './types';

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder('utf-8', { fatal: true });

function buildCtrCounter(nonce: Uint8Array): Uint8Array<ArrayBuffer> {
  const counter = new Uint8Array(new ArrayBuffer(16));
  counter.set(nonce, 0);
  // Start block counter at 1 (big-endian)
  counter[15] = 1;
  return counter;
}

async function computeTruncatedHmac(
  macKey: CryptoKey,
  data: Uint8Array
): Promise<Uint8Array<ArrayBuffer>> {
  const fullMac = await globalThis.crypto.subtle.sign(
    'HMAC',
    macKey,
    toArrayBufferBytes(data)
  );
  return new Uint8Array(fullMac.slice(0, MAC_BYTES));
}

function applyPkcs7Padding(
  data: Uint8Array,
  blockSize = PADDING_BLOCK_BYTES
): Uint8Array<ArrayBuffer> {
  const padLen = blockSize - (data.length % blockSize);
  const padded = new Uint8Array(new ArrayBuffer(data.length + padLen));
  padded.set(data, 0);
  padded.fill(padLen, data.length);
  return padded;
}

function removePkcs7Padding(
  padded: Uint8Array,
  blockSize = PADDING_BLOCK_BYTES
): Uint8Array {
  if (padded.length === 0 || padded.length % blockSize !== 0) {
    throw new CipherError('INTEGRITY_FAILED', '密文长度未按块对齐');
  }
  const padLen = padded[padded.length - 1]!;
  if (padLen < 1 || padLen > blockSize || padLen > padded.length) {
    throw new CipherError('INTEGRITY_FAILED', '密文填充校验失败');
  }
  let bad = 0;
  for (let i = padded.length - padLen; i < padded.length; i++) {
    bad |= padded[i]! ^ padLen;
  }
  if (bad !== 0) {
    throw new CipherError('INTEGRITY_FAILED', '密文填充校验失败');
  }
  return padded.subarray(0, padded.length - padLen);
}

function decodeUtf8Strict(bytes: Uint8Array): string {
  try {
    return TEXT_DECODER.decode(bytes);
  } catch {
    throw new CipherError('INVALID_FORMAT', '解密后的内容不是合法的 UTF-8 文本');
  }
}

/**
 * Inspect the protocol version (1 or 2) of a Base52 ciphertext without deriving keys.
 */
export function peekPacketVersion(ciphertextBase52: string): ProtocolVersion {
  const packet = decodeBase52(ciphertextBase52);
  if (packet.length < V1_MIN_PACKET_BYTES) {
    throw new CipherError(
      'INVALID_FORMAT',
      '密文长度过短，可能未完整复制或不是有效的 chat 密文'
    );
  }
  const version = (packet[0]! >> 4) & 0x0f;
  if (version === PROTOCOL_VERSION_V1) {
    return PROTOCOL_VERSION_V1;
  }
  if (version === PROTOCOL_VERSION_V2) {
    return PROTOCOL_VERSION_V2;
  }
  throw new CipherError(
    'UNSUPPORTED_VERSION',
    `不支持的协议版本：v${version}（当前支持 v${PROTOCOL_VERSION_V1} / v${PROTOCOL_VERSION_V2}）`
  );
}

/**
 * Encrypt arbitrary UTF-8 plaintext into a pure A-Za-z Base52 string.
 * Defaults to protocol v2 (encrypted ExpireAt + 16-byte PKCS#7 padding + 21-byte header).
 */
export async function encryptMessage(
  plaintext: string,
  masterKey: Uint8Array,
  options: EncryptOptions = {}
): Promise<string> {
  assertMasterKeyLength(masterKey);

  const rawNow = options.nowSeconds ?? Date.now() / 1000;
  if (!Number.isFinite(rawNow) || rawNow < 0) {
    throw new CipherError('INVALID_FORMAT', '当前时间戳无效');
  }
  const nowSeconds = Math.floor(rawNow);

  const epochSeconds = options.epochSeconds ?? DEFAULT_EPOCH_SECONDS;
  if (!Number.isFinite(epochSeconds) || epochSeconds <= 0) {
    throw new CipherError('INVALID_FORMAT', '时间窗粒度必须为大于 0 的有限数值');
  }

  const ttlSeconds = options.ttlSeconds ?? 0;
  if (!Number.isFinite(ttlSeconds) || ttlSeconds < 0) {
    throw new CipherError('INVALID_FORMAT', '有效期必须为非负有限数值');
  }

  const rawEpoch = Math.floor(nowSeconds / epochSeconds);
  if (rawEpoch < 0 || rawEpoch > MAX_UINT32) {
    throw new CipherError('INVALID_FORMAT', '时间窗数值超出 32 位无符号整数范围');
  }

  const hasTtl = ttlSeconds > 0;
  let expireAt = 0;
  if (hasTtl) {
    const rawExpireAt = nowSeconds + Math.floor(ttlSeconds);
    if (!Number.isSafeInteger(rawExpireAt) || rawExpireAt <= 0 || rawExpireAt > MAX_UINT32) {
      throw new CipherError(
        'INVALID_FORMAT',
        '消息过期时间超出支持范围（需在 2106 年之前）'
      );
    }
    expireAt = rawExpireAt;
  }

  const version: ProtocolVersion = options.protocolVersion ?? PROTOCOL_VERSION_V2;
  if (version !== PROTOCOL_VERSION_V1 && version !== PROTOCOL_VERSION_V2) {
    throw new CipherError('UNSUPPORTED_VERSION', `不支持的加密协议版本：v${version}`);
  }

  const plaintextBytes = TEXT_ENCODER.encode(plaintext);
  if (plaintextBytes.length > MAX_PLAINTEXT_BYTES) {
    throw new CipherError(
      'INVALID_FORMAT',
      `明文过大（${plaintextBytes.length} 字节），超出安全上限 ${MAX_PLAINTEXT_BYTES} 字节`
    );
  }

  const nonce = randomBytes(NONCE_BYTES);
  const { encKey, macKey, keyTag } = await deriveMessageKeys(
    masterKey,
    rawEpoch,
    nonce,
    version
  );

  const versionFlags = (version << 4) | (hasTtl ? FLAG_HAS_TTL : 0);

  if (version === PROTOCOL_VERSION_V1) {
    const ciphertextBuffer = await globalThis.crypto.subtle.encrypt(
      {
        name: 'AES-CTR',
        counter: buildCtrCounter(nonce),
        length: 32,
      },
      encKey,
      plaintextBytes
    );
    const ciphertextBytes = new Uint8Array(ciphertextBuffer);

    const packet = new Uint8Array(V1_HEADER_BYTES + ciphertextBytes.length + MAC_BYTES);
    const view = new DataView(packet.buffer);
    view.setUint8(0, versionFlags);
    view.setUint32(1, rawEpoch, false);
    view.setUint32(5, expireAt, false);
    packet.set(nonce, 9);
    packet.set(keyTag, 9 + NONCE_BYTES);
    packet.set(ciphertextBytes, V1_HEADER_BYTES);

    const authenticatedPortion = packet.subarray(0, V1_HEADER_BYTES + ciphertextBytes.length);
    const mac = await computeTruncatedHmac(macKey, authenticatedPortion);
    packet.set(mac, V1_HEADER_BYTES + ciphertextBytes.length);
    return encodeBase52(packet);
  }

  // Protocol v2: [optional 4B ExpireAt] || UTF-8 plaintext || 16B PKCS#7 padding
  const innerLen = (hasTtl ? 4 : 0) + plaintextBytes.length;
  const innerPayload = new Uint8Array(innerLen);
  if (hasTtl) {
    new DataView(innerPayload.buffer).setUint32(0, expireAt, false);
    innerPayload.set(plaintextBytes, 4);
  } else {
    innerPayload.set(plaintextBytes, 0);
  }

  const paddedPayload = applyPkcs7Padding(innerPayload, PADDING_BLOCK_BYTES);
  let ciphertextBytes: Uint8Array;
  try {
    const ciphertextBuffer = await globalThis.crypto.subtle.encrypt(
      {
        name: 'AES-CTR',
        counter: buildCtrCounter(nonce),
        length: 32,
      },
      encKey,
      paddedPayload
    );
    ciphertextBytes = new Uint8Array(ciphertextBuffer);
  } finally {
    zeroize(innerPayload);
    zeroize(paddedPayload);
  }

  // Assemble v2 Header(21) + Ciphertext + MAC(16)
  const packet = new Uint8Array(V2_HEADER_BYTES + ciphertextBytes.length + MAC_BYTES);
  const view = new DataView(packet.buffer);
  view.setUint8(0, versionFlags);
  view.setUint32(1, rawEpoch, false);
  packet.set(nonce, 5);
  packet.set(keyTag, 5 + NONCE_BYTES);
  packet.set(ciphertextBytes, V2_HEADER_BYTES);

  const authenticatedPortion = packet.subarray(0, V2_HEADER_BYTES + ciphertextBytes.length);
  const mac = await computeTruncatedHmac(macKey, authenticatedPortion);
  packet.set(mac, V2_HEADER_BYTES + ciphertextBytes.length);

  return encodeBase52(packet);
}

/**
 * Decrypt a pure A-Za-z Base52 ciphertext (supports both v2 and legacy v1 packets).
 * Strictly enforces:
 *   1. Base52 format, length bounds, version & known flags
 *   2. KeyTag match (supports automatic keyring matching)
 *   3. Independent HMAC-SHA256 verification (Encrypt-then-MAC)
 *   4. Authenticated TTL expiration check
 *   5. AES-256-CTR decryption, PKCS#7 unpadding (v2) & strict UTF-8 decoding
 */
export async function decryptMessage(
  ciphertextBase52: string,
  keys: Uint8Array | KeyEntry | KeyEntry[],
  options: DecryptOptions = {}
): Promise<DecryptResult> {
  const packet = decodeBase52(ciphertextBase52);
  if (packet.length < V1_MIN_PACKET_BYTES) {
    throw new CipherError(
      'INVALID_FORMAT',
      '密文长度过短，可能未完整复制或不是有效的 chat 密文'
    );
  }

  const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
  const versionFlags = view.getUint8(0);
  const version = (versionFlags >> 4) & 0x0f;
  const flags = versionFlags & 0x0f;

  if (version !== PROTOCOL_VERSION_V1 && version !== PROTOCOL_VERSION_V2) {
    throw new CipherError(
      'UNSUPPORTED_VERSION',
      `不支持的协议版本：v${version}（当前支持 v${PROTOCOL_VERSION_V1} / v${PROTOCOL_VERSION_V2}）`
    );
  }

  if ((flags & ~KNOWN_FLAGS_MASK) !== 0) {
    throw new CipherError(
      'UNSUPPORTED_VERSION',
      `密文包含当前版本不支持的扩展标志位 (0x${flags.toString(16)})`
    );
  }

  const rawNow = options.nowSeconds ?? Date.now() / 1000;
  if (!Number.isFinite(rawNow) || rawNow < 0) {
    throw new CipherError('INVALID_FORMAT', '当前时间戳无效');
  }
  const nowSeconds = Math.floor(rawNow);

  const hasTtl = (flags & FLAG_HAS_TTL) !== 0;
  const isV1 = version === PROTOCOL_VERSION_V1;
  const headerBytes = isV1 ? V1_HEADER_BYTES : V2_HEADER_BYTES;
  const minPacketBytes = isV1 ? V1_MIN_PACKET_BYTES : V2_MIN_PACKET_BYTES;

  if (packet.length < minPacketBytes) {
    throw new CipherError(
      'INVALID_FORMAT',
      '密文长度过短，可能未完整复制或不是有效的 chat 密文'
    );
  }

  const epoch = view.getUint32(1, false);
  const headerExpireAt = isV1 ? view.getUint32(5, false) : 0;
  const nonceOffset = isV1 ? 9 : 5;
  const nonce = packet.subarray(nonceOffset, nonceOffset + NONCE_BYTES);
  const packetKeyTag = packet.subarray(nonceOffset + NONCE_BYTES, headerBytes);

  const macOffset = packet.length - MAC_BYTES;
  const authenticatedPortion = packet.subarray(0, macOffset);
  const ciphertextBytes = packet.subarray(headerBytes, macOffset);
  const packetMac = packet.subarray(macOffset);

  if (!isV1 && (ciphertextBytes.length < PADDING_BLOCK_BYTES || ciphertextBytes.length % PADDING_BLOCK_BYTES !== 0)) {
    throw new CipherError('INVALID_FORMAT', 'v2 密文块长度格式无效');
  }

  const keyEntries: KeyEntry[] =
    keys instanceof Uint8Array
      ? [{ masterKey: keys }]
      : Array.isArray(keys)
        ? keys
        : [keys];

  if (keyEntries.length === 0) {
    throw new CipherError('INVALID_KEY', '未提供任何解密密钥');
  }

  let matchedKeyTag = false;

  for (const entry of keyEntries) {
    const derived = await deriveMessageKeys(entry.masterKey, epoch, nonce, version);
    if (!constantTimeEqual(derived.keyTag, packetKeyTag)) {
      continue;
    }

    matchedKeyTag = true;
    const expectedMac = await computeTruncatedHmac(
      derived.macKey,
      authenticatedPortion
    );

    if (!constantTimeEqual(expectedMac, packetMac)) {
      // Continue searching only in the 1-in-2^32 chance of a KeyTag collision across multiple keys
      continue;
    }

    if (isV1) {
      if (hasTtl) {
        if (headerExpireAt === 0) {
          throw new CipherError('INVALID_FORMAT', '密文包含无效的过期时间戳');
        }
        if (!options.ignoreExpiration && nowSeconds > headerExpireAt) {
          throw new CipherError(
            'MESSAGE_EXPIRED',
            `该消息已于 ${new Date(headerExpireAt * 1000).toLocaleString()} 过期，已拒绝解密`
          );
        }
      }

      const plaintextBuffer = await globalThis.crypto.subtle.decrypt(
        {
          name: 'AES-CTR',
          counter: buildCtrCounter(nonce),
          length: 32,
        },
        derived.encKey,
        toArrayBufferBytes(ciphertextBytes)
      );
      const plaintextBytes = new Uint8Array(plaintextBuffer);
      try {
        return {
          plaintext: decodeUtf8Strict(plaintextBytes),
          keyLabel: entry.label,
          epoch,
          expireAt: hasTtl ? headerExpireAt : 0,
          version,
        };
      } finally {
        zeroize(plaintextBytes);
      }
    }

    // Protocol v2: decrypt -> unpad -> check encrypted ExpireAt -> UTF-8 decode
    const decryptedBuffer = await globalThis.crypto.subtle.decrypt(
      {
        name: 'AES-CTR',
        counter: buildCtrCounter(nonce),
        length: 32,
      },
      derived.encKey,
      toArrayBufferBytes(ciphertextBytes)
    );
    const decryptedBytes = new Uint8Array(decryptedBuffer);

    try {
      const unpadded = removePkcs7Padding(decryptedBytes, PADDING_BLOCK_BYTES);
      let expireAt = 0;
      let plaintextSlice = unpadded;

      if (hasTtl) {
        if (unpadded.length < 4) {
          throw new CipherError('INTEGRITY_FAILED', '密文有效期字段损坏');
        }
        const innerView = new DataView(
          unpadded.buffer,
          unpadded.byteOffset,
          unpadded.byteLength
        );
        expireAt = innerView.getUint32(0, false);
        if (expireAt === 0) {
          throw new CipherError('INVALID_FORMAT', '密文包含无效的过期时间戳');
        }
        if (!options.ignoreExpiration && nowSeconds > expireAt) {
          throw new CipherError(
            'MESSAGE_EXPIRED',
            `该消息已于 ${new Date(expireAt * 1000).toLocaleString()} 过期，已拒绝解密`
          );
        }
        plaintextSlice = unpadded.subarray(4);
      }

      return {
        plaintext: decodeUtf8Strict(plaintextSlice),
        keyLabel: entry.label,
        epoch,
        expireAt,
        version,
      };
    } finally {
      zeroize(decryptedBytes);
    }
  }

  if (matchedKeyTag) {
    throw new CipherError(
      'INTEGRITY_FAILED',
      '密文校验失败：消息可能被篡改，或在复制粘贴时遗漏/多出了字符'
    );
  }

  throw new CipherError(
    'KEY_MISMATCH',
    '密钥不匹配：请检查接收人名字、口令或密钥是否与发送端一致'
  );
}

/**
 * High-performance recipient decryption:
 *   1. Peeks packet version (v1/v2) without running KDF
 *   2. If secretInput is a valid Base52 random key, tries it immediately (0 PBKDF2 iterations!)
 *   3. Falls back to version-matched PBKDF2 passphrase derivation only when needed
 */
export async function decryptWithRecipientSecret(
  ciphertextBase52: string,
  recipientName: string,
  secretInput: string,
  options: DecryptOptions = {}
): Promise<DecryptResult> {
  const recipient = normalizeRecipientName(recipientName);
  if (secretInput.trim().length === 0) {
    throw new CipherError('INVALID_KEY', '请填写口令或密钥');
  }

  const version = peekPacketVersion(ciphertextBase52);
  const inspected = inspectMasterKeyInput(secretInput);

  if (inspected.status === 'corrupted-key') {
    throw new CipherError('INVALID_KEY', inspected.message);
  }

  if (inspected.status === 'valid') {
    let boundKey: Uint8Array | null = null;
    try {
      boundKey = await bindMasterKeyToRecipient(inspected.key, recipient);
    } finally {
      zeroize(inspected.key);
    }

    try {
      return await decryptMessage(
        ciphertextBase52,
        { label: recipient, masterKey: boundKey },
        options
      );
    } catch (err) {
      if (!(err instanceof CipherError) || err.code !== 'KEY_MISMATCH') {
        throw err;
      }
      // Fall through only in the rare case where a long pure-letter passphrase decoded to 32B/34B
    } finally {
      zeroize(boundKey);
    }
  }

  const passKey = await deriveRecipientMasterKeyFromPassphrase(
    recipient,
    secretInput,
    version
  );
  try {
    return await decryptMessage(
      ciphertextBase52,
      { label: recipient, masterKey: passKey },
      options
    );
  } finally {
    zeroize(passKey);
  }
}

/**
 * Parse human-friendly TTL strings such as "30s", "10m", "1h", "7d", or "0".
 */
export function parseTtlString(input: string): number {
  const trimmed = input.trim().toLowerCase();
  if (trimmed === '' || trimmed === '0' || trimmed === 'none' || trimmed === 'never') {
    return 0;
  }

  const match = /^(\d+)(s|m|h|d)?$/.exec(trimmed);
  if (!match) {
    throw new CipherError(
      'INVALID_FORMAT',
      `无效的有效期格式 "${input}"，示例：30s、10m、1h、7d 或 0`
    );
  }

  const amount = Number(match[1]);
  const unit = match[2] ?? 's';
  const multiplier: Record<string, number> = {
    s: 1,
    m: 60,
    h: 3600,
    d: 86400,
  };
  const total = amount * multiplier[unit]!;
  if (!Number.isSafeInteger(total) || total < 0 || total > MAX_UINT32) {
    throw new CipherError(
      'INVALID_FORMAT',
      `有效期 "${input}" 超出支持上限`
    );
  }
  return total;
}
