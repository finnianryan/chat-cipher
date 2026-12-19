import {
  CipherError,
  MAX_BASE52_INPUT_BYTES,
  MAX_CIPHERTEXT_CHARS,
} from './types';

export const BASE52_ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';

const BASE = 52;
const CHUNK_DIGITS = 9; // 52^9 = 2,779,905,883,635,712 < Number.MAX_SAFE_INTEGER
const CHUNK_POWERS: bigint[] = [1n];
for (let i = 1; i <= CHUNK_DIGITS; i++) {
  CHUNK_POWERS.push(CHUNK_POWERS[i - 1]! * BigInt(BASE));
}
const CHUNK_BASE = CHUNK_POWERS[CHUNK_DIGITS]!;

const CHAR_TO_VALUE = new Map<string, number>();
for (let i = 0; i < BASE52_ALPHABET.length; i++) {
  CHAR_TO_VALUE.set(BASE52_ALPHABET[i]!, i);
}

const HEX_LUT: string[] = Array.from({ length: 256 }, (_, i) =>
  i.toString(16).padStart(2, '0')
);

/**
 * Encode arbitrary bytes into pure A-Za-z characters using exact BigInt base-52 conversion.
 * Leading 0x00 bytes are preserved as leading 'A' characters so encoding is 100% bijective.
 */
export function encodeBase52(bytes: Uint8Array): string {
  if (bytes.length === 0) {
    return '';
  }
  if (bytes.length > MAX_BASE52_INPUT_BYTES) {
    throw new CipherError(
      'INVALID_FORMAT',
      `输入数据过大（${bytes.length} 字节），超出安全上限 ${MAX_BASE52_INPUT_BYTES} 字节`
    );
  }

  let leadingZeros = 0;
  while (leadingZeros < bytes.length && bytes[leadingZeros] === 0) {
    leadingZeros++;
  }
  if (leadingZeros === bytes.length) {
    return 'A'.repeat(leadingZeros);
  }

  const hexParts: string[] = new Array(bytes.length - leadingZeros);
  for (let i = leadingZeros; i < bytes.length; i++) {
    hexParts[i - leadingZeros] = HEX_LUT[bytes[i]!]!;
  }
  let value = BigInt('0x' + hexParts.join(''));

  const chars: string[] = [];
  while (value >= CHUNK_BASE) {
    let rem = Number(value % CHUNK_BASE);
    value /= CHUNK_BASE;
    for (let j = 0; j < CHUNK_DIGITS; j++) {
      chars.push(BASE52_ALPHABET[rem % BASE]!);
      rem = Math.floor(rem / BASE);
    }
  }

  let rem = Number(value);
  while (rem > 0) {
    chars.push(BASE52_ALPHABET[rem % BASE]!);
    rem = Math.floor(rem / BASE);
  }

  for (let i = 0; i < leadingZeros; i++) {
    chars.push('A');
  }

  return chars.reverse().join('');
}

/**
 * Decode a pure A-Za-z Base52 string back into exact bytes.
 * All whitespace (spaces, line breaks from SMS/chat wrapping) is ignored.
 */
export function decodeBase52(input: string): Uint8Array {
  const cleaned = input.replace(/\s+/g, '');
  if (cleaned.length === 0) {
    return new Uint8Array(0);
  }
  if (cleaned.length > MAX_CIPHERTEXT_CHARS) {
    throw new CipherError(
      'INVALID_FORMAT',
      `密文长度过大（${cleaned.length} 字符），超出安全上限 ${MAX_CIPHERTEXT_CHARS} 字符`
    );
  }

  let leadingZeros = 0;
  while (leadingZeros < cleaned.length && cleaned[leadingZeros] === 'A') {
    leadingZeros++;
  }
  if (leadingZeros === cleaned.length) {
    return new Uint8Array(leadingZeros);
  }

  let value = 0n;
  for (let i = leadingZeros; i < cleaned.length; i += CHUNK_DIGITS) {
    const end = Math.min(i + CHUNK_DIGITS, cleaned.length);
    let chunkVal = 0;
    for (let j = i; j < end; j++) {
      const ch = cleaned[j]!;
      const digit = CHAR_TO_VALUE.get(ch);
      if (digit === undefined) {
        throw new CipherError(
          'INVALID_FORMAT',
          `密文包含非法字符 "${ch}"（仅允许纯大小写英文字母 A-Za-z）`
        );
      }
      chunkVal = chunkVal * BASE + digit;
    }
    value = value * CHUNK_POWERS[end - i]! + BigInt(chunkVal);
  }

  let hex = value.toString(16);
  if (hex.length % 2 === 1) {
    hex = '0' + hex;
  }

  const byteLen = hex.length / 2;
  const result = new Uint8Array(leadingZeros + byteLen);
  for (let i = 0; i < byteLen; i++) {
    result[leadingZeros + i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return result;
}
