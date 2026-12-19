# Web & CLI Usage and Integration Guide

[简体中文](../CLI_AND_WEB_GUIDE.md) | [English](CLI_AND_WEB_GUIDE.md)

This guide covers building, running, and integrating the `chat-cipher` offline Web app, Node.js CLI, and TypeScript Core API, along with error code troubleshooting.

---

## 1. Build & Test Commands

Run from the repository root (requires Node.js `>= 22.0.0`):

```bash
# Install dev dependencies (TypeScript, esbuild, @types/node)
npm install

# Full build (typecheck + CLI bundle + single-file offline Web bundle)
npm run build

# Individual targets
npm run typecheck
npm run build:cli
npm run build:web

# Run all 14 unit tests
npm test

# Remove dist/ build outputs
npm run clean
```

---

## 2. Offline Single-File Web App Guide

The build outputs a self-contained HTML file at `dist/web/chat-compiler.html` (~`58.6 KB`).

### 2.1 Desktop & Mobile Usage

- **Desktop**: Double-click `dist/web/chat-compiler.html` to open directly in Chrome, Edge, Safari, or Firefox, or host it on a local/intranet HTTPS server.
- **Mobile**: If your messaging app blocks `.html` attachments, zip `chat-compiler.html` before sending. On the receiving device, extract and save it locally, then open it in your system browser (iOS Safari / Android Chrome / Edge) rather than an in-app preview webview (some webviews restrict `crypto.subtle` or clipboard access).

### 2.2 Interface Controls

- **Top Bar**:
  - `Tools`: Opens a modal to generate a one-time 256-bit Base52 random key or inspect a ciphertext's structure without a key (protocol version, TTL flag, Epoch window, KeyTag, byte size, and SMS segment count).
  - `Wipe`: Immediately clears all form inputs, outputs, and in-memory state.
  - `Dark / Light`: Toggles theme (stored in memory only).
  - `中文 / EN`: Switches UI language live (auto-detects `navigator.language` on load; never writes to storage).
- **Shortcuts & Convenience Actions**:
  - Press `Ctrl + Enter` (`Cmd + Enter` on macOS) inside the plaintext or ciphertext box to encrypt or decrypt immediately.
  - Toggle `Group by 5` / `Continuous` display, copy with one click, or click `Verify in Decrypt` to round-trip check the output.
  - Click `Burn After Reading` on the Decrypt tab to clear the secret, ciphertext, and decrypted output in one step.

---

## 3. Command-Line Interface (CLI) Guide

Run directly via `node dist/cli/index.js`, or link globally with `npm link` to use the `chat` command.

### 3.1 Language Resolution Priority

The CLI supports Chinese and English automatically, resolved in this order:
1. Explicit flag: `-l en` / `--lang en` or `-l zh` / `--lang zh`
2. Environment variable: `CHAT_LANG=en` or `CHAT_LANG=zh`
3. System locale: `LC_ALL`, `LANG`, or `Intl.DateTimeFormat` default locale

### 3.2 Commands & Options

| Command / Alias | Description | Example |
| :--- | :--- | :--- |
| `chat` (no args) | Launch interactive TTY wizard (encrypt / decrypt / keygen) | `node dist/cli/index.js` |
| `e` / `enc` / `encrypt` | Encrypt plaintext and write pure-letter ciphertext to `stdout` | `chat e Alice "See you at 8" -t 1h` |
| `d` / `dec` / `decrypt` | Decrypt ciphertext and write plaintext or JSON to `stdout` | `chat d Alice "<ciphertext>" -j` |
| `k` / `keygen` | Generate a 34-byte checksummed Base52 random key | `chat k` |
| `--help` / `-h` / `help` | Display usage help | `chat --help --lang en` |

Common options:
- `-t, --ttl <duration>`: Message expiration window supporting `s`, `m`, `h`, `d` units (e.g., `30s`, `10m`, `1h`, `7d`). Pass `0`, `none`, or omit for no expiration.
- `-p, --pass [secret]`: Provide a passphrase or key; omit the value for a hidden TTY prompt. **On shared machines, prefer the hidden prompt or `CHAT_PASS` environment variable to keep secrets out of shell history and process lists**.
- `-k, --key <Base52Key>`: Explicitly pass a 256-bit Base52 random key.
- `--pass-prompt`: Force hidden terminal input.
- `-j, --json`: Output decrypted result as JSON: `{ plaintext, recipient, epoch, expireAt, version }`.
- `-l, --lang <zh|en>`: Override CLI language.
- `--`: End option parsing so remaining arguments are treated verbatim (useful for messages starting with `-`).

### 3.3 Script & Pipe Examples

**Bash / Zsh**:
```bash
# Encrypt and verify via pipe with JSON output
CHAT_PASS="shared-secret" node dist/cli/index.js e Alice "Deploy window 22:00 UTC" -t 2h \
  | CHAT_PASS="shared-secret" node dist/cli/index.js d Alice -j

# Encrypt plaintext starting with a hyphen
CHAT_PASS="shared-secret" node dist/cli/index.js e Alice -- "-urgent check"
```

**Windows PowerShell**:
```powershell
$env:CHAT_PASS = "shared-secret"
$cipher = node dist/cli/index.js e Alice "Deploy window 22:00 UTC" -t 2h
$cipher | node dist/cli/index.js d Alice -j
Remove-Item Env:CHAT_PASS
```

> **Note**: When encrypting with an empty secret to auto-generate a one-time key, the generated key is printed to `stderr` while the ciphertext goes to `stdout`, keeping pipe streams cleanly separated.

---

## 4. Core API Integration Example

To embed the zero-dependency cipher engine in your own TypeScript, Node.js, or browser project, import directly from `src/core/index.ts`:

```ts
import {
  resolveSenderCredentials,
  encryptMessage,
  decryptWithRecipientSecret,
  zeroize,
} from './src/core';

async function demo() {
  // 1. Leave secret empty to auto-generate a checksummed 256-bit Base52 random key
  const creds = await resolveSenderCredentials('Alice', '');
  let ciphertext: string;
  try {
    ciphertext = await encryptMessage('Confidential meeting notes', creds.effectiveMasterKey, {
      ttlSeconds: 3600,
    });
  } finally {
    zeroize(creds.effectiveMasterKey);
  }

  console.log('One-time key:', creds.generatedKeyBase52);
  console.log('Ciphertext:', ciphertext);

  // 2. Recipient decrypts with the same recipient name and key (skips PBKDF2 automatically)
  const result = await decryptWithRecipientSecret(
    ciphertext,
    'Alice',
    creds.generatedKeyBase52!
  );
  console.log('Plaintext:', result.plaintext, 'Protocol v' + result.version);
}

void demo();
```

---

## 5. Error Code Troubleshooting

All expected errors from the core engine are instances of `CipherError` with a structured `code` field:

| Error Code | Common Causes | Resolution |
| :--- | :--- | :--- |
| `INVALID_FORMAT` | Non-`A-Za-z` characters in ciphertext, truncated/oversized input, invalid TTL format, or 32-bit timestamp overflow | Remove stray punctuation or emojis; verify full ciphertext was copied; keep TTL before year 2106 |
| `UNSUPPORTED_VERSION` | Packet version is neither v1 nor v2, or unknown reserved flag bits are set | Confirm the ciphertext was produced by `chat-cipher` or upgrade to the latest release |
| `INVALID_KEY` | Missing recipient/secret, or 34-byte random key checksum mismatch | Re-check the one-time random key character by character for typos, missing letters, or case changes |
| `KEY_MISMATCH` | `KeyTag` does not match any candidate key | Verify that both **Recipient** (case-sensitive) and **Passphrase/Key** match the sender |
| `INTEGRITY_FAILED` | `KeyTag` matched, but `HMAC-SHA256` or `PKCS#7` padding verification failed | Ciphertext was altered in transit or partially copied; ask the sender to retransmit |
| `MESSAGE_EXPIRED` | Current local timestamp exceeds the authenticated `ExpireAt` inside the packet | The message has passed its sender-configured TTL; also verify local device clock accuracy |
