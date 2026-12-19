# chat-cipher

[简体中文](README.md) | [English](README_EN.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js >= 22](https://img.shields.io/badge/Node.js-%3E%3D22-339933.svg)](package.json)
[![Protocol v2](https://img.shields.io/badge/Protocol-v2%20(v1%20compat)-0b6bcb.svg)](docs/ARCHITECTURE.md)
[![Runtime Dependencies: 0](https://img.shields.io/badge/Runtime%20Deps-0-brightgreen.svg)](package.json)

**面向短信与即时通讯场景的一次性、零落盘、本地端到端纯字母（Base52，`A-Za-z`）密码编译器**——同一套零外部依赖的 TypeScript 核心同时编译为**单文件离线 Web 应用**与 **Node.js CLI 工具**，内置中英双语界面切换。

> **核心设计哲学**：最小信任面（Minimal Trust Surface）、零持久化存储（Zero Persistence）、纯字母通道兼容（Pure-Letter Channel Survival）与经认证的加密原语（Encrypt-then-MAC）。所有加解密计算均在本地内存通过标准 Web Crypto API（`crypto.subtle`）完成，不依赖任何后端服务器或第三方运行时库。

---

## 文档导航

| 文档 | 目标读者 | 核心内容 |
| :--- | :--- | :--- |
| **[深度架构与协议规范](docs/ARCHITECTURE.md)** | 安全审计人员、核心开发者 | Protocol v1/v2 报文二进制布局、两级密钥派生链、PBKDF2/HKDF 参数、Base52 分块双射编码公式、安全边界与已知局限 |
| **[通俗技术导读](docs/TECHNICAL_OVERVIEW.md)** | 非密码学专业读者、普通用户 | 无需密码学背景即可理解的工作原理：为什么只输出英文字母、接收人绑定如何工作、一次性密钥与口令的权衡 |
| **[Web 与 CLI 使用及集成指南](docs/CLI_AND_WEB_GUIDE.md)** | 终端用户、脚本/运维集成者 | 离线单文件分发、移动端打开方式、CLI 交互向导与管道模式、双语切换、Core API 嵌入式调用及常见错误排查 |

---

## 核心架构

```text
                       +-------------------------------------------+
                       |       输入: 接收人 + 口令/密钥 + 明文       |
                       +---------------------+---------------------+
                                             |
                   +-------------------------+-------------------------+
                   | (留空 / 34B Base52 随机密钥)                       | (用户口令)
                   v                                                   v
      +-------------------------+                         +-------------------------+
      |   256-bit 随机主密钥     |                         |  PBKDF2-HMAC-SHA512     |
      | + 2B SHA-256 校验和      |                         |  310,000 次迭代          |
      | + HKDF-SHA256 接收人绑定 |                         |  盐含规范化接收人名称     |
      +------------+------------+                         +------------+------------+
                   |                                                   |
                   +-------------------------+-------------------------+
                                             v
                       +-------------------------------------------+
                       |      Effective MasterKey (256-bit)        |
                       +---------------------+---------------------+
                                             | Level 1: HKDF-SHA256 (Epoch 时间窗)
                                             v
                       +-------------------------------------------+
                       |            EpochKey (256-bit)             |
                       +---------------------+---------------------+
                                             | Level 2: HKDF-SHA256 (12B 随机 Nonce)
                       +---------------------+---------------------+
                       |                     |                     |
                       v                     v                     v
                 K_enc (256b)          K_mac (256b)          KeyTag (32b)
                 AES-256-CTR           HMAC-SHA256           多密钥快速匹配
                       |                     |                     |
                       v                     |                     |
         [可选 4B ExpireAt] || UTF-8         |                     |
             + 16B PKCS#7 填充               |                     |
                       |                     |                     |
                       +---------> Header(21B) || Ciphertext <-----+
                                             |
                                             v  Encrypt-then-MAC (截断 128-bit)
                                   Packet = Header || Ciphertext || MAC(16B)
                                             |
                                             v  BigInt 分块双射 Base52 编码
                       +-------------------------------------------+
                       |        纯英文字母密文 (仅含 A-Za-z)         |
                       +-------------------------------------------+
```

---

## 核心规格与实测指标速览

以下参数与产物指标均与当前代码库实现及本地构建/测试输出核验一致：

| 维度 | 规格 / 实测值 | 说明 |
| :--- | :--- | :--- |
| **默认协议版本** | `Protocol v2`（自动兼容解密 `v1`） | 通过报文首字节高 4 位自动识别版本，无需手动切换 |
| **对称加密算法** | `AES-256-CTR` | 12 字节随机 Nonce + 4 字节大端计数器（起始值 `1`） |
| **完整性认证** | 独立 `HMAC-SHA256`（截断 128-bit） | 先加密后认证（Encrypt-then-MAC），覆盖 Header 与 Ciphertext |
| **口令密钥派生（v2）** | `PBKDF2-HMAC-SHA512`，`310,000` 次迭代 | 接收人名称经 NFC 与隐形字符清理后直接混入盐值，有效规避跨接收人预计算表 |
| **流量分析缓解（v2）** | 16 字节 `PKCS#7` 块填充 + 加密载荷内嵌 `ExpireAt` | 隐藏短消息精确长度与明文过期时间 |
| **密文字符集与膨胀率** | 纯 ASCII 字母 `A-Za-z`（Base52），理论约 `1.404` 字符/字节 | 不含数字、符号或 URL 敏感字符；解码自动忽略空格与换行 |
| **输入安全上限** | 明文上限 `256 KiB`，密文字符上限 `400,000` | 防止恶意超长输入引发内存或计算资源耗尽 |
| **离线 Web 构建产物** | `dist/web/chat-compiler.html`（实测 `58.6 KB`） | 单文件零外链，内置中英双语与明暗主题，CSP 禁止网络连接 |
| **CLI 构建产物** | `dist/cli/index.js`（实测 `55.2 KB`） | 打包为单一 ESM 可执行文件，零运行时外部依赖 |
| **单元测试覆盖** | `14 / 14` 项通过（`node --test`） | 覆盖 Base52 往返与 DoS 上限、v1/v2 互通、TTL、篡改检测、密钥校验和与接收人绑定 |

---

## 仓库目录结构

```text
chat-cipher/
├── README.md                     # 项目首页（简体中文）
├── README_EN.md                  # Project Homepage (English)
├── LICENSE                       # MIT 开源协议
├── package.json                  # 项目清单、构建与测试脚本
├── tsconfig.json                 # TypeScript 严格模式配置
├── scripts/
│   └── build-web.mjs             # 单文件离线 HTML 打包脚本
├── src/
│   ├── core/                     # 零依赖核心密码学模块（浏览器与 Node.js 共用）
│   │   ├── index.ts              # 公共 API 导出入口
│   │   ├── types.ts              # 协议常量、错误码（CipherError）与类型定义
│   │   ├── base52.ts             # BigInt 分块双射 Base52 编解码器
│   │   ├── kdf.ts                # PBKDF2 / HKDF 密钥派生、校验和与内存擦除工具
│   │   └── cipher.ts             # Protocol v1/v2 加解密、PKCS#7 填充与 TTL 校验
│   ├── cli/                      # Node.js 命令行工具
│   │   ├── index.ts              # 参数解析、交互向导与管道模式实现
│   │   └── i18n.ts               # CLI 中英双语资源与语言自动检测
│   └── web/                      # 单文件离线 Web 界面
│       ├── template.html         # 内联严格 CSP 的 HTML 骨架
│       ├── styles.css            # 响应式明暗主题样式
│       ├── app.ts                # 纯内存交互状态管理与密文结构解析器
│       └── i18n.ts               # Web 中英双语资源（零 localStorage 写入）
├── tests/
│   ├── base52.test.ts            # Base52 编码边界与性能上限测试（4 项）
│   └── cipher.test.ts            # 协议 v1/v2、KDF、TTL 与篡改测试（10 项）
└── docs/                         # 技术与使用文档体系
    ├── ARCHITECTURE.md           # 深度架构与密码学协议规范（中文）
    ├── TECHNICAL_OVERVIEW.md     # 通俗技术导读（中文）
    ├── CLI_AND_WEB_GUIDE.md      # Web 与 CLI 使用及集成指南（中文）
    └── en/                       # 1:1 英文镜像文档
        ├── ARCHITECTURE.md
        ├── TECHNICAL_OVERVIEW.md
        └── CLI_AND_WEB_GUIDE.md
```

---

## Quick Start

### 1. 环境准备

- **离线 Web 应用**：任意支持 Web Crypto API（`crypto.subtle`）的现代浏览器（Chrome、Edge、Safari、Firefox）。
- **构建与 CLI 运行**：Node.js `>= 22.0.0`（推荐 Node.js 24）。

### 2. 安装开发依赖并构建

```bash
npm install
npm run build
```

构建完成后将生成两份独立产物（位于 `dist/`，已被 `.gitignore` 忽略）：
- 单文件离线网页：`dist/web/chat-compiler.html`
- 单文件 CLI 脚本：`dist/cli/index.js`

### 3. 运行单元测试

```bash
npm test
```

### 4. 快速体验

**离线 Web 端**：直接用浏览器双击打开 `dist/web/chat-compiler.html`。页面右上角支持一键切换中/英文界面、明/暗主题及立即清屏。

**命令行 CLI 端**（也可执行 `npm link` 后直接使用 `chat` 命令）：

```bash
# 启动交互式向导（支持加密、解密与一次性密钥生成）
node dist/cli/index.js

# 加密消息（自动隐藏提示输入口令；直接回车可自动生成 256-bit 一次性随机密钥）
node dist/cli/index.js e Alice "晚上8点见" -t 1h

# 解密消息（自动兼容 v1 / v2）
node dist/cli/index.js d Alice "<纯字母密文>"

# 管道自动化与 JSON 元数据输出（支持 --lang en / zh 指定输出语言）
CHAT_PASS="shared-secret" node dist/cli/index.js e Alice "Hello" | CHAT_PASS="shared-secret" node dist/cli/index.js d Alice -j
```

更多用法与移动端注意事项请参阅 [Web 与 CLI 使用及集成指南](docs/CLI_AND_WEB_GUIDE.md)。

---

## 安全边界、已知局限与免责声明

为保持工程透明度，以下明确列出本项目的安全前提与能力边界：

1. **带外密钥交换前提**：本工具为对称密码编译器，不提供非对称密钥协商。发送方与接收方必须通过**与密文传输不同的独立渠道**约定共享口令或传递一次性随机密钥。
2. **前向安全性（Forward Secrecy）边界**：基于长期共享口令或复用随机密钥时，若基础密钥泄露，攻击者可解密历史截获密文。如需实现单次会话前向安全，请为每次对话留空口令以生成**一次性 256-bit 随机密钥**并在使用后丢弃。
3. **重放与元数据时序**：消息不维护跨设备状态数据库，接收端无法自动拦截同一密文在有效期（TTL）内的重复投递；同时 `Epoch` 时间窗（默认 1 小时粒度）位于未加密的报文头中，网络观察者可获知密文大致生成时段。
4. **JavaScript 运行时内存模型限制**：核心层在关键路径使用 `zeroize()` 将密钥 `Uint8Array` 原位清零，但受限于 JavaScript 引擎中字符串不可变特性与垃圾回收机制，无法保证明文或口令字符串在物理内存中即时擦除。
5. **客户端时钟依赖**：带 TTL 的消息过期判定依赖接收端本地系统时钟；若接收端系统时间严重偏差，可能导致提前过期或延迟过期。
6. **未经过独立第三方密码学审计**：本项目基于标准 Web Crypto API 原语构建并通过内部单元测试验证，但尚未接受专业第三方安全机构的正式密码学审计。请勿将其作为生命安全或高风险合规场景的唯一防护手段。

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
