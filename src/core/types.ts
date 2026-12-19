export const PROTOCOL_VERSION_V1 = 0x01;
export const PROTOCOL_VERSION_V2 = 0x02;
export const PROTOCOL_VERSION = PROTOCOL_VERSION_V2;
export type ProtocolVersion = typeof PROTOCOL_VERSION_V1 | typeof PROTOCOL_VERSION_V2;

export const FLAG_HAS_TTL = 0x01;
export const KNOWN_FLAGS_MASK = FLAG_HAS_TTL;

export const DEFAULT_EPOCH_SECONDS = 3600; // 1 hour
export const MASTER_KEY_BYTES = 32;
export const KEY_CHECKSUM_BYTES = 2;
export const MASTER_KEY_V2_BYTES = MASTER_KEY_BYTES + KEY_CHECKSUM_BYTES; // 34 bytes
export const NONCE_BYTES = 12;
export const KEY_TAG_BYTES = 4;
export const MAC_BYTES = 16;
export const PADDING_BLOCK_BYTES = 16;

export const MAX_UINT32 = 0xffffffff;
export const MAX_PLAINTEXT_BYTES = 256 * 1024; // 256 KiB
export const MAX_BASE52_INPUT_BYTES = MAX_PLAINTEXT_BYTES + 4096;
export const MAX_CIPHERTEXT_CHARS = 400_000;

// v1 Header layout: VersionFlags(1) + Epoch(4) + ExpireAt(4) + Nonce(12) + KeyTag(4) = 25 bytes
export const V1_HEADER_BYTES = 1 + 4 + 4 + NONCE_BYTES + KEY_TAG_BYTES;
export const V1_MIN_PACKET_BYTES = V1_HEADER_BYTES + MAC_BYTES; // 41 bytes

// v2 Header layout: VersionFlags(1) + Epoch(4) + Nonce(12) + KeyTag(4) = 21 bytes
// ExpireAt (optional 4 bytes) is encrypted inside the 16-byte padded payload.
export const V2_HEADER_BYTES = 1 + 4 + NONCE_BYTES + KEY_TAG_BYTES;
export const V2_MIN_PACKET_BYTES = V2_HEADER_BYTES + PADDING_BLOCK_BYTES + MAC_BYTES; // 53 bytes

// Default (v2) aliases
export const HEADER_BYTES = V2_HEADER_BYTES;
export const MIN_PACKET_BYTES = V2_MIN_PACKET_BYTES;

export type CipherErrorCode =
  | 'INVALID_FORMAT'
  | 'UNSUPPORTED_VERSION'
  | 'INVALID_KEY'
  | 'KEY_MISMATCH'
  | 'INTEGRITY_FAILED'
  | 'MESSAGE_EXPIRED';

export class CipherError extends Error {
  public readonly code: CipherErrorCode;

  constructor(code: CipherErrorCode, message: string) {
    super(message);
    this.name = 'CipherError';
    this.code = code;
  }
}

export interface KeyEntry {
  label?: string;
  masterKey: Uint8Array;
}

export interface EncryptOptions {
  /** Message validity duration in seconds. 0 or undefined means never expires. */
  ttlSeconds?: number;
  /** Epoch window duration in seconds. Defaults to 3600 (1 hour). */
  epochSeconds?: number;
  /** Current Unix timestamp in seconds. Defaults to Date.now() / 1000. */
  nowSeconds?: number;
  /** Target protocol version. Defaults to 2 (v2). */
  protocolVersion?: ProtocolVersion;
}

export interface DecryptOptions {
  /** Current Unix timestamp in seconds. Defaults to Date.now() / 1000. */
  nowSeconds?: number;
  /** Skip TTL expiration check (e.g., for diagnostics). Defaults to false. */
  ignoreExpiration?: boolean;
}

export interface DecryptResult {
  plaintext: string;
  keyLabel?: string;
  epoch: number;
  expireAt: number;
  version: number;
}
