# chat-cipher

[简体中文](README.md) | [English](README_EN.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js >= 22](https://img.shields.io/badge/Node.js-%3E%3D22-339933.svg)](package.json)
[![Protocol v2](https://img.shields.io/badge/Protocol-v2%20(v1%20compat)-0b6bcb.svg)](docs/en/ARCHITECTURE.md)
[![Runtime Dependencies: 0](https://img.shields.io/badge/Runtime%20Deps-0-brightgreen.svg)](package.json)

**An ephemeral, zero-storage, local end-to-end pure-letter (Base52, `A-Za-z`) cipher compiler for SMS and messaging apps** — a single zero-dependency TypeScript core compiled into both a **single-file offline Web app** and a **Node.js CLI**, with built-in Chinese/English UI switching.

> **Core Design Philosophy**: Minimal Trust Surface, Zero Persistence, Pure-Letter Channel Survival, and Authenticated Encryption (Encrypt-then-MAC). All cryptographic operations execute locally in memory via the standard Web Crypto API (`crypto.subtle`), with no backend server and zero third-party runtime dependencies.

---

## Documentation Navigation

| Document | Audience | Key Topics |
| :--- | :--- | :--- |
| **[Architecture & Cryptographic Protocol](docs/en/ARCHITECTURE.md)** | Security auditors, core developers | Protocol v1/v2 binary packet layouts, two-level key derivation chain, PBKDF2/HKDF parameters, chunked bijective Base52 formulas, security boundaries, and known limitations |
| **[Accessible Technical Overview](docs/en/TECHNICAL_OVERVIEW.md)** | Non-cryptography readers, everyday users | Plain-language explanation of how it works: why pure letters matter, how recipient binding isolates keys, and passphrase vs. one-time key trade-offs |
| **[Web & CLI Usage and Integration Guide](docs/en/CLI_AND_WEB_GUIDE.md)** | End users, script/ops integrators | Offline single-file distribution, mobile browser tips, CLI interactive wizard & pipe workflows, bilingual switching, Core API integration, and troubleshooting |

---

## Core Architecture

```text
                       +-------------------------------------------+
                       |   Input: Recipient + Secret/Key + Text    |
                       +---------------------+---------------------+
                                             |
                   +-------------------------+-------------------------+
                   | (Blank / 34B Base52 Random Key)                   | (User Passphrase)
                   v                                                   v
      +-------------------------+                         +-------------------------+
      |  256-bit Random Key     |                         |   PBKDF2-HMAC-SHA512    |
      | + 2B SHA-256 Checksum   |                         |   310,000 iterations    |
      | + HKDF-SHA256 Binding   |                         |   Normalized recipient  |
      |   to Recipient Name     |                         |   mixed into salt       |
      +------------+------------+                         +------------+------------+
                   |                                                   |
                   +-------------------------+-------------------------+
                                             v
                       +-------------------------------------------+
                       |      Effective MasterKey (256-bit)        |
                       +---------------------+---------------------+
                                             | Level 1: HKDF-SHA256 (Epoch Window)
                                             v
                       +-------------------------------------------+
                       |            EpochKey (256-bit)             |
                       +---------------------+---------------------+
                                             | Level 2: HKDF-SHA256 (12B Random Nonce)
                       +---------------------+---------------------+
                       |                     |                     |
                       v                     v                     v
                 K_enc (256b)          K_mac (256b)          KeyTag (32b)
                 AES-256-CTR           HMAC-SHA256           Fast Keyring Match
                       |                     |                     |
                       v                     |                     |
         [Optional 4B ExpireAt] || UTF-8     |                     |
             + 16B PKCS#7 Padding            |                     |
                       |                     |                     |
                       +---------> Header(21B) || Ciphertext <-----+
                                             |
                                             v  Encrypt-then-MAC (128-bit truncated)
                                   Packet = Header || Ciphertext || MAC(16B)
                                             |
                                             v  Chunked Bijective BigInt Base52
                       +-------------------------------------------+
                       |    Pure-Letter Ciphertext (A-Za-z only)   |
                       +-------------------------------------------+
```

---

## Cryptographic Specifications & Measured Artifacts

All parameters and build metrics below are verified directly against the current source code and local build/test outputs:

| Dimension | Specification / Measured Value | Notes |
| :--- | :--- | :--- |
| **Default Protocol** | `Protocol v2` (auto-decrypts legacy `v1`) | Automatically detected from the upper 4 bits of the first packet byte |
| **Symmetric Cipher** | `AES-256-CTR` | 12-byte random Nonce + 4-byte big-endian block counter (starts at `1`) |
| **Integrity Protection** | Independent `HMAC-SHA256` (truncated to 128-bit) | Encrypt-then-MAC covering both Header and Ciphertext |
| **Passphrase KDF (v2)** | `PBKDF2-HMAC-SHA512`, `310,000` iterations | Normalized recipient name (NFC, invisible chars stripped) mixed into salt to mitigate cross-recipient precomputation |
| **Traffic-Analysis Mitigation (v2)** | 16-byte `PKCS#7` block padding + encrypted `ExpireAt` | Obscures exact short-message length and hides expiration timestamp inside the ciphertext |
| **Alphabet & Expansion** | Pure ASCII letters `A-Za-z` (Base52), ~`1.404` chars/byte | No digits, symbols, or URL-sensitive characters; decoder ignores all whitespace and line breaks |
| **Input Safety Bounds** | Max plaintext `256 KiB`, max ciphertext `400,000` chars | Prevents memory or CPU exhaustion from oversized untrusted inputs |
| **Offline Web Artifact** | `dist/web/chat-compiler.html` (measured `58.6 KB`) | Single self-contained HTML with built-in EN/ZH switcher, light/dark themes, and strict offline CSP |
| **CLI Artifact** | `dist/cli/index.js` (measured `55.2 KB`) | Bundled single-file ESM executable with zero runtime external dependencies |
| **Unit Test Coverage** | `14 / 14` passing (`node --test`) | Covers Base52 round-trips & DoS bounds, v1/v2 compatibility, TTL, tamper detection, checksummed keys, and recipient binding |

---

## Repository Structure

```text
chat-cipher/
├── README.md                     # Project Homepage (Simplified Chinese)
├── README_EN.md                  # Project Homepage (English)
├── LICENSE                       # MIT License
├── package.json                  # Manifest, build, and test scripts
├── tsconfig.json                 # Strict TypeScript compiler configuration
├── scripts/
│   └── build-web.mjs             # Single-file offline HTML bundler
├── src/
│   ├── core/                     # Zero-dependency cryptography core (shared by Web & Node.js)
│   │   ├── index.ts              # Public API barrel exports
│   │   ├── types.ts              # Protocol constants, CipherError codes, and TypeScript types
│   │   ├── base52.ts             # Chunked bijective BigInt Base52 codec
│   │   ├── kdf.ts                # PBKDF2 / HKDF key derivation, key checksums, and zeroize()
│   │   └── cipher.ts             # Protocol v1/v2 encryption/decryption, PKCS#7 padding, and TTL
│   ├── cli/                      # Node.js command-line interface
│   │   ├── index.ts              # Argument parser, interactive wizard, and pipe mode
│   │   └── i18n.ts               # CLI bilingual messages and locale auto-detection
│   └── web/                      # Single-file offline Web application
│       ├── template.html         # HTML shell with strict inline CSP
│       ├── styles.css            # Responsive light/dark theme stylesheet
│       ├── app.ts                # Ephemeral in-memory UI state and packet inspector
│       └── i18n.ts               # Web bilingual messages (zero localStorage usage)
├── tests/
│   ├── base52.test.ts            # Base52 edge-case and throughput/DoS tests (4 tests)
│   └── cipher.test.ts            # Protocol v1/v2, KDF, TTL, and tamper tests (10 tests)
└── docs/                         # Bilingual technical documentation suite
    ├── ARCHITECTURE.md           # Deep Architecture & Protocol Spec (Chinese)
    ├── TECHNICAL_OVERVIEW.md     # Accessible Technical Overview (Chinese)
    ├── CLI_AND_WEB_GUIDE.md      # Web & CLI Usage and Integration Guide (Chinese)
    └── en/                       # 1:1 English mirror documentation
        ├── ARCHITECTURE.md
        ├── TECHNICAL_OVERVIEW.md
        └── CLI_AND_WEB_GUIDE.md
```

---

## Quick Start

### 1. Requirements

- **Offline Web App**: Any modern desktop or mobile browser supporting the Web Crypto API (`crypto.subtle`) — Chrome, Edge, Safari, or Firefox.
- **Build & CLI**: Node.js `>= 22.0.0` (Node.js 24 recommended).

### 2. Install Dev Dependencies & Build

```bash
npm install
npm run build
```

This generates two standalone artifacts inside `dist/` (ignored by `.gitignore`):
- Single-file offline Web app: `dist/web/chat-compiler.html`
- Bundled CLI executable: `dist/cli/index.js`

### 3. Run Unit Tests

```bash
npm test
```

### 4. Try It Out

**Offline Web App**: Double-click `dist/web/chat-compiler.html` in your browser. Use the top-right controls to toggle EN/Chinese, switch light/dark themes, or wipe all in-memory state immediately.

**CLI** (or run `npm link` to invoke `chat` globally):

```bash
# Launch interactive wizard (encrypt / decrypt / keygen)
node dist/cli/index.js

# Encrypt a message (prompts hidden secret; press Enter to auto-generate a one-time 256-bit key)
node dist/cli/index.js e Alice "Meet at 8pm" -t 1h

# Decrypt a message (automatically handles v1 and v2)
node dist/cli/index.js d Alice "<pure-letter-ciphertext>"

# Pipe automation with JSON metadata output (supports --lang en / zh)
CHAT_PASS="shared-secret" node dist/cli/index.js e Alice "Hello" | CHAT_PASS="shared-secret" node dist/cli/index.js d Alice -j
```

See the [Web & CLI Usage and Integration Guide](docs/en/CLI_AND_WEB_GUIDE.md) for full options and mobile browser recommendations.

---

## Security Boundaries, Known Limitations & Disclaimer

To maintain full engineering transparency, the following security assumptions and boundaries apply:

1. **Out-of-Band Key Exchange Required**: This tool is a symmetric cipher compiler without asymmetric key agreement. Both parties must exchange their shared passphrase or one-time random key over a **separate channel** from the ciphertext.
2. **Forward Secrecy Scope**: Reusing a long-lived passphrase or master key does not provide per-session forward secrecy; compromising that base secret allows decrypting previously captured ciphertexts. For single-session forward secrecy, leave the secret field blank to generate a **one-time 256-bit random key** and discard it after use.
3. **Replay & Metadata Timing**: Because the design is stateless and stores no cross-device history, a recipient cannot automatically detect replayed ciphertexts within a message's TTL window. In addition, the `Epoch` window (1-hour granularity by default) resides in the unencrypted header, revealing the approximate time window in which a packet was created.
4. **JavaScript Memory Model Constraints**: The core calls `zeroize()` to overwrite key `Uint8Array` buffers in place, but because JavaScript strings are immutable and memory reclamation is governed by the runtime garbage collector, immediate physical erasure of plaintext or passphrase strings cannot be guaranteed.
5. **Client Clock Dependency**: TTL expiration checks rely on the recipient's local system clock; significant clock skew may cause premature rejection or delayed expiration.
6. **No Independent Third-Party Audit**: While built on standard Web Crypto API primitives and covered by automated unit tests, this codebase has not undergone a formal independent cryptographic audit. Do not rely on it as the sole safeguard for life-critical or high-risk compliance workloads.

---

## License

Released under the [MIT License](LICENSE).
