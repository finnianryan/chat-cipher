# 深度架构与密码学协议规范

[简体中文](ARCHITECTURE.md) | [English](en/ARCHITECTURE.md)

本文档基于 `chat-cipher` 当前代码实现（`src/core/`、`src/cli/`、`src/web/`）详细阐述系统架构、Protocol v1/v2 二进制报文格式、密钥派生数学定义、Base52 分块双射编码原理以及安全边界。

---

## 1. 系统分层架构

项目采用三层解耦结构，核心密码学逻辑零外部运行时依赖，严格依赖标准 Web Crypto API（`globalThis.crypto.subtle` 与 `globalThis.crypto.getRandomValues`），在现代浏览器与 Node.js 22+ 环境中行为保持一致：

| 层级 | 目录 | 核心职责 | 运行时依赖 |
| :--- | :--- | :--- | :--- |
| **Core 核心层** | `src/core/` | Base52 编解码、PBKDF2/HKDF 派生、AES-256-CTR 加解密、HMAC-SHA256 认证、PKCS#7 填充、TTL 校验 | 无（仅标准 Web Crypto API） |
| **CLI 交互层** | `src/cli/` | 参数解析、非回显 TTY 口令读取、管道 Stdin/Stdout 流式处理、JSON 输出与中英双语切换 | 仅 Node.js 内置 `node:readline/promises` |
| **Web 离线层** | `src/web/` | 单文件零外链 UI、严格 CSP 沙箱、实时密文字节结构解析器、纯内存状态与一键清屏 | 无（由 `scripts/build-web.mjs` 内联打包） |

---

## 2. 协议报文结构（Protocol v1 / v2）

密文在进入 Base52 编码前是一个大端字节序（Big-Endian）二进制报文。首字节 `VersionFlags` 划分为：
- 高 4 位：协议版本号（`0x01` 表示 v1，`0x02` 表示 v2）。
- 低 4 位：扩展标志位（`FLAG_HAS_TTL = 0x01`，其余保留位 `0x02 | 0x04 | 0x08` 必须为 `0`，否则解码阶段直接抛出 `UNSUPPORTED_VERSION`）。

### 2.1 Protocol v2（默认协议）

Protocol v2 旨在缓解短消息流量分析并隐藏消息过期时间戳：

```text
+---------------+------------+-------------+------------+-------------------------------+-------------+
| VersionFlags  |   Epoch    |    Nonce    |   KeyTag   |      Encrypted Payload        |     MAC     |
|    1 byte     |  4 bytes   |  12 bytes   |  4 bytes   |     16 * k bytes (k >= 1)     |  16 bytes   |
+---------------+------------+-------------+------------+-------------------------------+-------------+
|<---------------- Authenticated Header (21 bytes) ---->|                               |
|<----------------------------- Authenticated Portion (HMAC-SHA256 输入) -------------->|
```

- **Header 长度**：`21` 字节（`V2_HEADER_BYTES`）。
- **最小报文长度**：`21 + 16 + 16 = 53` 字节（`V2_MIN_PACKET_BYTES`）。
- **内部明文载荷（加密前）**：
  - 当 `FLAG_HAS_TTL = 1` 时：`Inner = ExpireAt(4B, uint32 BE) || UTF8(Plaintext)`
  - 当 `FLAG_HAS_TTL = 0` 时：`Inner = UTF8(Plaintext)`
  - 随后对 `Inner` 执行 16 字节块对齐的 `PKCS#7` 填充（`padLen = 16 - (Inner.length mod 16)`，始终填充 1 至 16 字节），使密文长度均为 16 字节的整数倍。
- **MAC**：对 `Header || Ciphertext` 计算 `HMAC-SHA256` 并取前 16 字节（128-bit）。

### 2.2 Protocol v1（向后兼容解密）

代码库保留了对历史 v1 报文的完整自动识别与解密支持（默认加密仅产出 v2，除非显式传入 `protocolVersion: 1`）：

```text
+---------------+------------+------------+-------------+------------+--------------------+-------------+
| VersionFlags  |   Epoch    |  ExpireAt  |    Nonce    |   KeyTag   | Encrypted Payload  |     MAC     |
|    1 byte     |  4 bytes   |  4 bytes   |  12 bytes   |  4 bytes   |      n bytes       |  16 bytes   |
+---------------+------------+------------+-------------+------------+--------------------+-------------+
|<-------------------- Authenticated Header (25 bytes) ------------->|
```

- **Header 长度**：`25` 字节（`V1_HEADER_BYTES`）；最小报文长度 `41` 字节（`V1_MIN_PACKET_BYTES`）。
- **与 v2 的核心差异**：v1 的 `ExpireAt` 位于明文头中（经 MAC 保护但未加密），且不对明文执行 `PKCS#7` 块填充；v1 口令派生使用 `PBKDF2-HMAC-SHA256` 加静态盐后再做 `HKDF` 接收人绑定。

---

## 3. 密钥体系与派生规范

### 3.1 接收人名称规范化

移动端通讯录或聊天软件复制人名时常附带不可见的零宽字符或双向文本控制符（BiDi Marks）。`normalizeRecipientName()` 对接收人名称执行以下确定性清理：
1. 清除正则 `/[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/g` 匹配的不可见控制符。
2. 去除首尾空白（`trim()`）。
3. 执行 Unicode `NFC` 规范化，若结果为空则抛出 `INVALID_KEY`。

### 3.2 根主密钥（Effective MasterKey）生成

系统支持三种凭据模式，最终均输出 256-bit（32 字节）接收人绑定的 `EffectiveMasterKey`：

1. **口令模式（Protocol v2 默认）**：
   $$\text{MasterKey}_{\text{v2}} = \text{PBKDF2-HMAC-SHA512}\big(\text{passphrase},\ \text{"chat-cipher-recipient-kdf-v2:"} \parallel \text{recipient},\ 310000,\ 256\big)$$
   将规范化后的接收人名称直接混入 PBKDF2 盐值，使相同口令在不同接收人之间产生完全隔离的盐空间，有效规避跨接收人预计算字典攻击。
   （在未指定接收人的直连兼容路径中，盐值为 `chat-cipher-master-kdf-v2`。）

2. **随机密钥模式（256-bit 一次性或预共享随机密钥）**：
   - 生成：`RawKey` 由 `crypto.getRandomValues` 生成 32 字节随机数。
   - 校验和封装（v2 格式，34 字节）：
     $$\text{Checksum} = \text{SHA256}(\text{"chat-key-v2:"} \parallel \text{RawKey})_{[0..1]}$$
     $$\text{KeyString} = \text{Base52}(\text{RawKey} \parallel \text{Checksum})$$
     2 字节校验和在输入或粘贴时可即时捕获绝大多数单字错漏，并阻止损坏的密钥静默回退为口令模式（抛出 `INVALID_KEY`）。同时向后兼容 32 字节无校验和的旧版 v1 随机密钥。
   - 接收人绑定：
     $$\text{MasterKey}_{\text{rand}} = \text{HKDF-SHA256}\big(\text{IKM}=\text{RawKey},\ \text{salt}=\text{"chat-cipher-recipient-v1"},\ \text{info}=\text{recipient},\ L=256\big)$$
   - **解密端惰性优化**：`decryptWithRecipientSecret()` 会先通过 `peekPacketVersion()` 读取报文版本，若输入被识别为合法 Base52 随机密钥，则直接走 `HKDF` 验证，跳过 310,000 次 `PBKDF2` 计算（实测解密耗时低于 50 ms）。

### 3.3 两级消息密钥派生（Level 1 & Level 2 HKDF）

每条消息均在当前时间窗（Epoch）与随机 12 字节 `Nonce` 下派生独立的工作密钥，避免同一主密钥下不同消息共享加密流或 MAC 密钥：

- **时间窗计算**：
  $$\text{epoch} = \left\lfloor \frac{\text{nowSeconds}}{\text{epochSeconds}} \right\rfloor \in [0,\ 2^{32}-1]$$
  默认 `epochSeconds = 3600`（1 小时粒度）。
- **Level 1（时间窗滚动密钥）**：
  $$\text{EpochKey} = \text{HKDF-SHA256}\big(\text{IKM}=\text{MasterKey},\ \text{salt}=\text{EPOCH\_SALT},\ \text{info}=\text{uint32BE}(\text{epoch}),\ L=256\big)$$
  其中 v2 使用 `chat-cipher-epoch-v2`，v1 使用 `chat-cipher-epoch-v1`。
- **Level 2（单消息隔离密钥）**：
  以随机 12 字节 `Nonce` 作为 `salt`，从 `EpochKey` 并行派生三组独立材料：
  - `K_enc`（256-bit `AES-CTR` 密钥，v2 `info = "chat-enc-v2"`）
  - `K_mac`（256-bit `HMAC-SHA256` 密钥，v2 `info = "chat-mac-v2"`）
  - `KeyTag`（32-bit 密钥指纹，v2 `info = "chat-key-id-v2"`）

---

## 4. 加密、认证与解密校验流程

### 4.1 加密（Encrypt-then-MAC）

1. 校验输入时间戳、`epochSeconds`、`ttlSeconds` 均为合法有限数，确保 `epoch` 与 `expireAt = nowSeconds + floor(ttlSeconds)` 不超出 `MAX_UINT32`（`0xFFFFFFFF`，约对应 UTC 2106 年 2 月）。
2. 校验 UTF-8 明文字节长度不超过 `MAX_PLAINTEXT_BYTES`（`256 KiB` = `262,144` 字节）。
3. 构造 16 字节 `AES-CTR` 初始计数器：`Counter = Nonce(12B) || 0x00000001`（`length: 32` 表示低 32 位作为大端块计数器）。
4. 对填充后的载荷执行 `AES-256-CTR` 加密，拼接 `Header || Ciphertext` 后以 `K_mac` 计算 `HMAC-SHA256` 并截断为 16 字节追加至尾部。

### 4.2 解密与恒定时间校验

解密流程严格按以下顺序执行，并在密钥指纹与 MAC 比较中采用恒定时间比较 `constantTimeEqual()` 以降低时序侧信道风险：

1. Base52 解码并检查最大字符数（`400,000` 字符）、最小报文长度、协议版本及保留标志位。
2. 遍历候选密钥列表（支持多联系人密钥环自动匹配）：
   - 派生 `(K_enc, K_mac, KeyTag)`，比对 `KeyTag`；不匹配则跳过。
   - 对 `Header || Ciphertext` 重新计算 16 字节 MAC 并恒定时间比对；若 `KeyTag` 命中但所有命中项的 MAC 均失败，则抛出 `INTEGRITY_FAILED`（准确区分“密钥不匹配 `KEY_MISMATCH`”与“密文被篡改或复制截断 `INTEGRITY_FAILED`”）。
3. MAC 验证通过后，方执行 `AES-256-CTR` 解密，以恒定时间逻辑校验并移除 `PKCS#7` 填充（v2）。
4. 若 `FLAG_HAS_TTL = 1`，解析内部 `ExpireAt` 并与当前时间戳比较；当 `!ignoreExpiration && nowSeconds > expireAt` 时抛出 `MESSAGE_EXPIRED`。
5. 使用 `new TextDecoder('utf-8', { fatal: true })` 执行严格 UTF-8 解码，并在 `finally` 块中调用 `zeroize()` 清零解密缓冲区。

---

## 5. Base52 分块双射编码

为使密文在短信（GSM-7 / UCS-2 编码转换）、即时通讯过滤与自动换行场景下保持高兼容性，项目实现了一套无损双射的 Base52 编码器（`src/core/base52.ts`）：

- **字母表**：`ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz`（共 52 个 ASCII 字母，索引 `0..51`）。
- **前导零保留**：输入字节数组前端连续的 `k` 个 `0x00` 字节一一映射为输出前端的 `k` 个 `'A'` 字符，保证字节序列与字符串之间的严格双射（Bijection）。
- **分块 `BigInt` 加速**：由于 $52^9 = 2,779,905,883,635,712 < 2^{53} - 1$（`Number.MAX_SAFE_INTEGER`），编码与解码均以 9 位 Base52 字符为一块在原生 `Number` 与 `BigInt` 间转换，显著降低长报文的大数取模开销（单元测试实测 32 KiB 随机数据往返耗时约 120 ms）。
- **理论空间膨胀率**：
  $$\text{Expansion Ratio} = \frac{\log_2 256}{\log_2 52} = \frac{8}{\log_2 52} \approx 1.4036\ \text{chars/byte}$$
  相比 Base64（约 `1.333` 字符/字节），Base52 仅增加约 `5.3%` 长度开销，换取零符号、零数字、零等号填充的纯字母输出。

---

## 6. Web 单文件安全隔离与内存生命周期

`scripts/build-web.mjs` 使用 `esbuild` 将 `src/web/app.ts`（及其引用的 `src/core/` 与 `src/web/i18n.ts`）打包压缩为 IIFE，并与 `styles.css` 内联写入 `template.html`，生成单一离线文件 `dist/web/chat-compiler.html`（实测 `58.6 KB`）。

- **严格内容安全策略（CSP）**：
  ```http
  default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'
  ```
  浏览器内核强制阻断所有 `fetch`、`XMLHttpRequest`、`WebSocket`、外部脚本与表单提交。
- **零持久化存储**：代码不调用 `localStorage`、`sessionStorage`、`IndexedDB` 或 `document.cookie`；语言与暗色主题偏好亦仅保存在运行时内存对象 `state` 中，刷新或关闭标签页即重置。
- **反自动填充**：所有敏感输入框均声明 `autocomplete="off"`、`autocapitalize="off"`、`autocorrect="off"`、`spellcheck="false"`。

---

## 7. 能力边界与已知局限

| 类别 | 当前边界 / 局限说明 | 缓解建议 |
| :--- | :--- | :--- |
| **密钥分发** | 纯对称体制，不内置非对称公钥基础设施（PKI）或 Diffie-Hellman 协商 | 务必通过独立于密文传输的带外渠道交换口令或一次性密钥 |
| **前向安全** | 长期复用同一口令或主密钥时不具备会话级前向安全 | 对高敏感单次消息，留空口令让系统自动生成一次性 256-bit 随机密钥 |
| **元数据暴露** | `VersionFlags`、`Epoch`（1 小时粒度）、`Nonce`、`KeyTag` 及 16 字节对齐后的大致长度在密文中可被解析 | 如需避免暴露精确时间窗，可在集成 API 时按需调大 `epochSeconds` |
| **重放防护** | 无状态架构不记录历史 `Nonce`，无法自动识别有效期内的重放密文 | 结合短有效期（如 `10m` / `1h`）与对话上下文人工确认 |
| **JS 内存残留** | `zeroize()` 可清零 `Uint8Array`，但 JS 字符串不可变，需等待引擎 GC 回收 | 阅后点击“清屏 / 阅后清空”并关闭浏览器标签页或终端会话 |
| **时钟与 2106 上限** | TTL 依赖本地系统时钟；32 位无符号时间戳上限为 UTC 2106-02-07 | 确保通信双方设备已同步网络时间（NTP） |
