# Architecture & Cryptographic Protocol Specification

[简体中文](../ARCHITECTURE.md) | [English](ARCHITECTURE.md)

This document details the system architecture, Protocol v1/v2 binary packet layouts, mathematical key derivation specifications, chunked bijective Base52 encoding, and security boundaries verified directly against `src/core/`, `src/cli/`, and `src/web/`.

---

## 1. Layered System Architecture

The repository uses a three-layer decoupled design. The core cryptographic engine has zero third-party runtime dependencies and relies solely on the standard Web Crypto API (`globalThis.crypto.subtle` and `globalThis.crypto.getRandomValues`), ensuring consistent behavior across modern browsers and Node.js 22+:

| Layer | Directory | Responsibilities | Runtime Dependencies |
| :--- | :--- | :--- | :--- |
| **Core Engine** | `src/core/` | Base52 codec, PBKDF2/HKDF derivation, AES-256-CTR encryption/decryption, HMAC-SHA256 authentication, PKCS#7 padding, TTL enforcement | None (standard Web Crypto API only) |
| **CLI Layer** | `src/cli/` | Argument parsing, non-echoing TTY secret prompts, Stdin/Stdout pipe support, JSON output, and EN/ZH localization | Built-in `node:readline/promises` only |
| **Offline Web Layer** | `src/web/` | Self-contained offline UI, strict CSP sandbox, keyless packet structure inspector, in-memory state, and one-click wipe | None (inlined by `scripts/build-web.mjs`) |

---

## 2. Binary Packet Structure (Protocol v1 / v2)

Before Base52 encoding, every ciphertext is serialized as a big-endian binary packet. The leading `VersionFlags` byte is split into:
- Upper 4 bits: protocol version (`0x01` for v1, `0x02` for v2).
- Lower 4 bits: extension flags (`FLAG_HAS_TTL = 0x01`; all reserved bits `0x02 | 0x04 | 0x08` must be `0`, otherwise decryption throws `UNSUPPORTED_VERSION`).

### 2.1 Protocol v2 (Default)

Protocol v2 mitigates short-message traffic analysis and conceals expiration timestamps inside the encrypted payload:

```text
+---------------+------------+-------------+------------+-------------------------------+-------------+
| VersionFlags  |   Epoch    |    Nonce    |   KeyTag   |      Encrypted Payload        |     MAC     |
|    1 byte     |  4 bytes   |  12 bytes   |  4 bytes   |     16 * k bytes (k >= 1)     |  16 bytes   |
+---------------+------------+-------------+------------+-------------------------------+-------------+
|<---------------- Authenticated Header (21 bytes) ---->|                               |
|<--------------------------- Authenticated Portion (HMAC-SHA256 input) --------------->|
```

- **Header length**: `21` bytes (`V2_HEADER_BYTES`).
- **Minimum packet length**: `21 + 16 + 16 = 53` bytes (`V2_MIN_PACKET_BYTES`).
- **Inner plaintext payload (before encryption)**:
  - When `FLAG_HAS_TTL = 1`: `Inner = ExpireAt(4B, uint32 BE) || UTF8(Plaintext)`
  - When `FLAG_HAS_TTL = 0`: `Inner = UTF8(Plaintext)`
  - `Inner` is then padded using 16-byte `PKCS#7` padding (`padLen = 16 - (Inner.length mod 16)`, always adding 1 to 16 bytes) so every v2 ciphertext payload is a multiple of 16 bytes.
- **MAC**: `HMAC-SHA256` computed over `Header || Ciphertext` and truncated to the first 16 bytes (128 bits).

### 2.2 Protocol v1 (Backward-Compatible Decryption)

The engine retains automatic detection and decryption of legacy v1 packets (encryption defaults to v2 unless `protocolVersion: 1` is explicitly requested):

```text
+---------------+------------+------------+-------------+------------+--------------------+-------------+
| VersionFlags  |   Epoch    |  ExpireAt  |    Nonce    |   KeyTag   | Encrypted Payload  |     MAC     |
|    1 byte     |  4 bytes   |  4 bytes   |  12 bytes   |  4 bytes   |      n bytes       |  16 bytes   |
+---------------+------------+------------+-------------+------------+--------------------+-------------+
|<-------------------- Authenticated Header (25 bytes) ------------->|
```

- **Header length**: `25` bytes (`V1_HEADER_BYTES`); minimum packet length `41` bytes (`V1_MIN_PACKET_BYTES`).
- **Key differences from v2**: `ExpireAt` resides in the authenticated plaintext header (unencrypted), no `PKCS#7` padding is applied, and passphrase derivation uses legacy `PBKDF2-HMAC-SHA256` with a static salt followed by `HKDF` recipient binding.

---

## 3. Key Hierarchy & Derivation Specification

### 3.1 Recipient Name Normalization

Contact names copied from mobile address books or chat apps frequently carry invisible zero-width or bidirectional (BiDi) control characters. `normalizeRecipientName()` applies deterministic sanitization:
1. Strips invisible format characters matching `/[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/g`.
2. Trims leading and trailing whitespace (`trim()`).
3. Applies Unicode `NFC` normalization and throws `INVALID_KEY` if the resulting string is empty.

### 3.2 Effective MasterKey Resolution

All three credential modes produce a 256-bit (32-byte) recipient-bound `EffectiveMasterKey`:

1. **Passphrase Mode (Protocol v2 default)**:
   $$\text{MasterKey}_{\text{v2}} = \text{PBKDF2-HMAC-SHA512}\big(\text{passphrase},\ \text{"chat-cipher-recipient-kdf-v2:"} \parallel \text{recipient},\ 310000,\ 256\big)$$
   Mixing the normalized recipient name directly into the PBKDF2 salt isolates the salt domain per recipient and effectively mitigates cross-recipient precomputed dictionary tables.
   (In direct non-recipient compatibility mode, the salt is `chat-cipher-master-kdf-v2`.)

2. **Random Key Mode (256-bit One-Time or Pre-Shared Random Key)**:
   - Generation: `RawKey` is 32 cryptographically random bytes from `crypto.getRandomValues`.
   - Checksummed encoding (v2 format, 34 bytes total):
     $$\text{Checksum} = \text{SHA256}(\text{"chat-key-v2:"} \parallel \text{RawKey})_{[0..1]}$$
     $$\text{KeyString} = \text{Base52}(\text{RawKey} \parallel \text{Checksum})$$
     The 2-byte checksum catches copy/paste typos immediately and prevents corrupted keys from silently falling back to passphrase mode (throwing `INVALID_KEY`). Legacy 32-byte unchecksummed v1 random keys remain supported for decoding.
   - Recipient binding:
     $$\text{MasterKey}_{\text{rand}} = \text{HKDF-SHA256}\big(\text{IKM}=\text{RawKey},\ \text{salt}=\text{"chat-cipher-recipient-v1"},\ \text{info}=\text{recipient},\ L=256\big)$$
   - **Lazy Decryption Fast Path**: `decryptWithRecipientSecret()` inspects the packet version first via `peekPacketVersion()`. When the input is recognized as a valid Base52 random key, it attempts `HKDF` binding directly and skips the 310,000-iteration `PBKDF2` step (measured decryption time under 50 ms).

### 3.3 Two-Level Per-Message Key Derivation (HKDF-SHA256)

Every message derives isolated working keys from the current Epoch window and a fresh 12-byte random `Nonce`:

- **Epoch computation**:
  $$\text{epoch} = \left\lfloor \frac{\text{nowSeconds}}{\text{epochSeconds}} \right\rfloor \in [0,\ 2^{32}-1]$$
  Default `epochSeconds = 3600` (1-hour windows).
- **Level 1 (Epoch Rolling Key)**:
  $$\text{EpochKey} = \text{HKDF-SHA256}\big(\text{IKM}=\text{MasterKey},\ \text{salt}=\text{EPOCH\_SALT},\ \text{info}=\text{uint32BE}(\text{epoch}),\ L=256\big)$$
  Where `EPOCH_SALT` is `chat-cipher-epoch-v2` for v2 (`chat-cipher-epoch-v1` for v1).
- **Level 2 (Per-Message Isolated Subkeys)**:
  Using the 12-byte random `Nonce` as `salt`, three independent materials are derived in parallel from `EpochKey`:
  - `K_enc`: 256-bit `AES-CTR` key (v2 `info = "chat-enc-v2"`)
  - `K_mac`: 256-bit `HMAC-SHA256` key (v2 `info = "chat-mac-v2"`)
  - `KeyTag`: 32-bit key fingerprint (v2 `info = "chat-key-id-v2"`)

---

## 4. Encryption, Authentication & Verification Flow

### 4.1 Encryption (Encrypt-then-MAC)

1. Validate that `nowSeconds`, `epochSeconds`, and `ttlSeconds` are finite and within bounds, rejecting any `epoch` or `expireAt = nowSeconds + floor(ttlSeconds)` exceeding `MAX_UINT32` (`0xFFFFFFFF`, roughly February 2106 UTC).
2. Enforce `MAX_PLAINTEXT_BYTES` (`256 KiB` = `262,144` bytes).
3. Construct the 16-byte `AES-CTR` initial counter block: `Counter = Nonce(12B) || 0x00000001` (`length: 32` big-endian block counter).
4. Encrypt the padded payload with `AES-256-CTR`, assemble `Header || Ciphertext`, compute `HMAC-SHA256` with `K_mac`, and append the 16-byte truncated MAC.

### 4.2 Decryption & Constant-Time Verification

Decryption enforces strict ordering and uses `constantTimeEqual()` for `KeyTag` and MAC verification to reduce timing side-channel leakage:

1. Decode Base52 while enforcing `MAX_CIPHERTEXT_CHARS` (`400,000` chars), minimum packet length, supported protocol version, and reserved flag bits.
2. Iterate over candidate keys (supporting multi-contact keyrings):
   - Derive `(K_enc, K_mac, KeyTag)` and compare `KeyTag`; skip on mismatch.
   - Recompute the 16-byte MAC over `Header || Ciphertext` and compare in constant time. If `KeyTag` matched but all MAC checks fail, throw `INTEGRITY_FAILED` (cleanly distinguishing `KEY_MISMATCH` from tampered or truncated ciphertexts).
3. Only after MAC verification succeeds, decrypt with `AES-256-CTR` and validate/strip `PKCS#7` padding in constant time (v2).
4. If `FLAG_HAS_TTL = 1`, read the authenticated `ExpireAt` and throw `MESSAGE_EXPIRED` when `!ignoreExpiration && nowSeconds > expireAt`.
5. Decode strictly via `new TextDecoder('utf-8', { fatal: true })` and zeroize the decrypted buffer in a `finally` block.

---

## 5. Chunked Bijective Base52 Encoding

To ensure ciphertexts survive SMS encoding conversions, messaging filters, and arbitrary line wrapping, `src/core/base52.ts` implements a lossless bijective Base52 codec:

- **Alphabet**: `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz` (52 ASCII letters, values `0..51`).
- **Leading-Zero Preservation**: Every leading `0x00` byte maps 1:1 to a leading `'A'` character, maintaining a strict bijection between byte arrays and strings.
- **Chunked `BigInt` Arithmetic**: Because $52^9 = 2,779,905,883,635,712 < 2^{53} - 1$ (`Number.MAX_SAFE_INTEGER`), encoding and decoding process 9 Base52 digits per chunk in native `Number` arithmetic before combining into `BigInt`, keeping large buffers fast (unit tests verify a 32 KiB random buffer round-trips in ~120 ms).
- **Theoretical Expansion Ratio**:
  $$\text{Expansion Ratio} = \frac{\log_2 256}{\log_2 52} = \frac{8}{\log_2 52} \approx 1.4036\ \text{chars/byte}$$
  Compared to Base64 (~`1.333` chars/byte), Base52 adds only ~`5.3%` length overhead while avoiding all digits, symbols, and padding characters.

---

## 6. Offline Web Sandbox & Memory Lifecycle

`scripts/build-web.mjs` bundles and minifies `src/web/app.ts` (including `src/core/` and `src/web/i18n.ts`) as an IIFE with `esbuild`, then inlines both CSS and JS into `template.html` to produce a single offline file `dist/web/chat-compiler.html` (measured `58.6 KB`).

- **Strict Content Security Policy (CSP)**:
  ```http
  default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'
  ```
  The browser engine blocks all `fetch`, `XMLHttpRequest`, `WebSocket`, external scripts, and form submissions.
- **Zero Persistent Storage**: The app never accesses `localStorage`, `sessionStorage`, `IndexedDB`, or `document.cookie`. UI locale and theme preferences exist strictly in the ephemeral in-memory `state` object and reset on refresh or tab close.
- **Autofill Suppression**: Sensitive fields declare `autocomplete="off"`, `autocapitalize="off"`, `autocorrect="off"`, and `spellcheck="false"`.

---

## 7. Security Boundaries & Known Limitations

| Area | Boundary / Limitation | Mitigation |
| :--- | :--- | :--- |
| **Key Distribution** | Symmetric-only design; no built-in PKI or Diffie-Hellman key agreement | Exchange passphrases or one-time keys over a separate channel from the ciphertext |
| **Forward Secrecy** | Reusing a passphrase or master key does not provide session-level forward secrecy | Leave the secret blank for high-sensitivity messages to generate a one-time 256-bit random key |
| **Metadata Visibility** | `VersionFlags`, `Epoch` (1-hour granularity), `Nonce`, `KeyTag`, and 16-byte-aligned size are inspectable in the packet | Increase `epochSeconds` via Core API if coarser time windows are required |
| **Replay Protection** | Stateless design keeps no nonce history and cannot reject replayed packets before TTL expiry | Use short TTL windows (e.g., `10m` / `1h`) and verify conversational context |
| **JS Memory Retention** | `zeroize()` clears `Uint8Array` buffers, but JS strings are immutable until garbage-collected | Click Wipe / Burn After Reading and close the browser tab or terminal session after use |
| **Clock & Year-2106 Limit** | TTL enforcement relies on local system time; 32-bit unsigned timestamps cap at UTC 2106-02-07 | Ensure both endpoints synchronize system time via NTP |
