# Accessible Technical Overview

[简体中文](../TECHNICAL_OVERVIEW.md) | [English](TECHNICAL_OVERVIEW.md)

If you are not a cryptography specialist but want to understand how `chat-cipher` works and how it protects your SMS and chat messages, this guide breaks down the core ideas in clear, plain engineering terms.

---

## 1. Why Pure-Letter (Base52) Ciphertext?

Most encryption tools output strings containing `+`, `/`, `=`, digits, or punctuation (such as Base64 or hexadecimal). When pasted into SMS, instant messengers, emails, or web forms, those characters often cause practical issues:
- Messaging filters or gateways may strip, escape, or flag symbol-heavy strings as broken URLs, verification codes, or spam;
- Copying long strings on mobile devices frequently inserts spaces or line breaks;
- Legacy SMS gateways may switch character encodings when encountering non-standard characters, reducing single-SMS capacity.

`chat-cipher` losslessly encodes the encrypted binary packet into **ASCII letters only (`A-Za-z`)** using Base52 encoding. On decryption, all spaces and line breaks are automatically ignored — even if a message is split across multiple SMS segments or formatted into 5-letter groups, pasting the entire block back decrypts cleanly.

---

## 2. How a Message Gets Encrypted

You can think of the encryption pipeline as **three independent locks plus a tamper-evident seal**:

1. **Lock 1: Recipient Name Binding**
   Both sender and recipient enter the same **Recipient** name (for example, `Alice`) along with their shared secret. The recipient name is cryptographically bound into key derivation, so even if you reuse the same passphrase with `Alice` and `Bob`, their derived keys are completely isolated. The tool also strips invisible formatting characters that mobile address books often attach during copy/paste.

2. **Lock 2: Brute-Force-Resistant Passphrase Stretching (or a One-Time Random Key)**
   - If you type a memorable **passphrase**, the tool runs `310,000` iterations of `PBKDF2-HMAC-SHA512`, making offline password guessing significantly more expensive.
   - If you leave the secret field **blank**, the tool generates a 256-bit random key (~48 letters) with an embedded 2-byte checksum. If the recipient mistypes or drops even a single letter when entering that key, the tool detects the checksum error immediately instead of silently treating it as a regular passphrase.

3. **Lock 3: Per-Message Unique Keys & Length Padding**
   Encrypting the exact same message twice with the same passphrase produces two completely different ciphertexts. Each message uses a fresh 12-byte random `Nonce` combined with the current 1-hour time window (Epoch) to derive dedicated encryption and authentication keys.
   In addition, Protocol v2 pads payloads to 16-byte blocks and encrypts optional expiration timestamps (TTL) inside the payload, preventing observers from immediately inferring exact short-message lengths or expiration times from the packet header.

4. **Tamper-Evident Seal: Encrypt-then-MAC**
   After encryption, an independent `HMAC-SHA256` key generates a 128-bit authentication tag over the entire packet. Before decrypting anything, the recipient verifies this tag. If even one letter was altered in transit or dropped during copy/paste, decryption is refused and the tool clearly distinguishes between a **key mismatch** and **tampered/incomplete ciphertext**.

---

## 3. Why the Single-File Web App Stays Offline and Leaves No Trace

Building the project produces `dist/web/chat-compiler.html` (~58.6 KB), with all styling and cryptographic code inlined into a single file:
- **Works Completely Offline**: Save it locally on your computer or phone and open it with Wi-Fi and cellular data turned off.
- **Browser-Enforced Network Block**: The HTML header sets a strict Content Security Policy (`connect-src 'none'`), instructing the browser engine to block any outbound network request.
- **Zero Persistent Storage**: Nothing is written to `localStorage`, `IndexedDB`, or cookies. Clicking **Wipe** or refreshing/closing the tab clears the ephemeral in-memory state.

---

## 4. Recommended Practices vs. Common Pitfalls

| Scenario | Recommended Practice | Avoid |
| :--- | :--- | :--- |
| **Sharing passphrases or one-time keys** | Deliver the secret over a **different channel** than the ciphertext (e.g., ciphertext over SMS, key via voice call or in person) | Sending the ciphertext and one-time key back-to-back in the same chat thread |
| **High-sensitivity one-off messages** | Leave the secret blank to generate a one-time 256-bit random key and discard it after use | Using short, guessable passphrases (e.g., `123456` or dates) |
| **Expiring messages (TTL)** | Choose an appropriate window (`10m`, `1h`, `24h`, `7d`) and ensure both devices have accurate clocks | Assuming TTL remotely deletes messages from chat history (it only causes the tool to reject decryption after expiry) |
| **Using the offline HTML on mobile** | Save `chat-compiler.html` locally and open it in your system browser (Safari / Chrome / Edge) | Opening it inside an in-app chat preview webview (which may restrict clipboard access or Web Crypto API) |

For binary packet layouts and mathematical formulas, see the [Architecture & Cryptographic Protocol Specification](ARCHITECTURE.md).
