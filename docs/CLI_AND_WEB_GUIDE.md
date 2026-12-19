# Web 与 CLI 使用及集成指南

[简体中文](CLI_AND_WEB_GUIDE.md) | [English](en/CLI_AND_WEB_GUIDE.md)

本文档提供 `chat-cipher` 离线 Web 端、命令行 CLI 端以及 TypeScript Core API 的完整操作说明、脚本集成示例与常见故障排查。

---

## 1. 构建与测试命令

在仓库根目录执行（需 Node.js `>= 22.0.0`）：

```bash
# 安装开发依赖（TypeScript、esbuild、@types/node）
npm install

# 完整构建（类型检查 + CLI 打包 + 单文件离线 Web 打包）
npm run build

# 单独执行类型检查 / 构建 CLI / 构建 Web
npm run typecheck
npm run build:cli
npm run build:web

# 运行全部 14 项单元测试
npm test

# 清理 dist/ 构建产物
npm run clean
```

---

## 2. 离线单文件 Web 端指南

构建后产物位于 `dist/web/chat-compiler.html`（实测约 `58.6 KB`）。

### 2.1 桌面端与移动端打开方式

- **桌面端**：双击 `dist/web/chat-compiler.html` 即可在 Chrome、Edge、Safari 或 Firefox 中直接运行；亦可将其通过本地静态服务器或内网 HTTPS 分发。
- **移动端**：若聊天软件拦截 `.html` 附件，可先压缩为 `.zip` 再发送给对方；接收方解压保存至本地后，请通过系统浏览器（iOS Safari / Android Chrome / Edge）打开，避免使用聊天应用内置预览 WebView（部分 WebView 在 `file://` 或受限上下文中可能未开放 `crypto.subtle`）。

### 2.2 界面功能速览

- **顶部工具栏**：
  - `工具`：打开弹窗生成一次性 256-bit 纯字母随机密钥，或使用**密文结构解析器**（无需密钥即可查看协议版本、TTL 标记、Epoch 时间窗、KeyTag、字节与短信条数）。
  - `清屏`：立即清空所有表单输入、结果区域与内存状态。
  - `暗色 / 浅色`：切换界面主题（仅存于内存）。
  - `EN / 中文`：实时切换中英文界面（初始化自动检测 `navigator.language`，不写入任何存储）。
- **快捷操作**：
  - 在明文框或密文框中按 `Ctrl + Enter`（macOS 为 `Cmd + Enter`）立即执行加密或解密。
  - 加密结果支持切换 `5 位分组` / `连续显示`、一键复制以及 `填入解密校验`。
  - 解密结果提供 `阅后清空` 按钮，一键清除当前口令、密文与还原的明文。

---

## 3. 命令行 CLI 指南

可通过 `node dist/cli/index.js` 直接运行，或在仓库根目录执行 `npm link` 后全局使用 `chat` 命令。

### 3.1 语言选择优先级

CLI 自动适配中英双语，优先级从高到低为：
1. 显式参数：`-l en` / `--lang en` 或 `-l zh` / `--lang zh`
2. 环境变量：`CHAT_LANG=en` 或 `CHAT_LANG=zh`
3. 系统区域变量：`LC_ALL`、`LANG` 或 `Intl.DateTimeFormat` 默认区域

### 3.2 命令与选项清单

| 命令 / 别名 | 说明 | 示例 |
| :--- | :--- | :--- |
| `chat`（无参数） | 在交互终端中启动向导（加密 / 解密 / 生成密钥） | `node dist/cli/index.js` |
| `e` / `enc` / `encrypt` | 加密明文并输出纯字母密文至 `stdout` | `chat e Alice "明天见" -t 1h` |
| `d` / `dec` / `decrypt` | 解密纯字母密文并输出明文或 JSON 至 `stdout` | `chat d Alice "<密文>" -j` |
| `k` / `keygen` | 生成一条 34 字节（含校验和）Base52 随机密钥 | `chat k` |
| `--help` / `-h` / `help` | 显示帮助信息 | `chat --help --lang en` |

常用选项：
- `-t, --ttl <时长>`：消息有效期，支持 `s`、`m`、`h`、`d` 单位（如 `30s`、`10m`、`1h`、`7d`），传 `0`、`none` 或省略表示永不过期。
- `-p, --pass [口令]`：提供口令或密钥；省略值时在 TTY 中无回显读取。**共享主机上建议优先使用无回显提示或 `CHAT_PASS` 环境变量，避免口令留在 Shell 历史或进程列表中**。
- `-k, --key <Base52密钥>`：显式传入 256-bit Base52 随机密钥。
- `--pass-prompt`：强制使用无回显终端输入。
- `-j, --json`：解密时以 JSON 格式输出 `{ plaintext, recipient, epoch, expireAt, version }`。
- `-l, --lang <zh|en>`：覆盖 CLI 显示语言。
- `--`：终止选项解析，后续参数全部按明文或密文处理（适用于以 `-` 开头的内容）。

### 3.3 脚本与管道集成示例

**Bash / Zsh**：
```bash
# 使用环境变量通过管道完成加密与 JSON 解密校验
CHAT_PASS="shared-secret" node dist/cli/index.js e Alice "部署窗口 22:00 UTC" -t 2h \
  | CHAT_PASS="shared-secret" node dist/cli/index.js d Alice -j

# 加密以短横线开头的明文
CHAT_PASS="shared-secret" node dist/cli/index.js e Alice -- "-urgent check"
```

**Windows PowerShell**：
```powershell
$env:CHAT_PASS = "shared-secret"
$cipher = node dist/cli/index.js e Alice "部署窗口 22:00 UTC" -t 2h
$cipher | node dist/cli/index.js d Alice -j
Remove-Item Env:CHAT_PASS
```

> **提示**：当加密留空口令自动生成一次性随机密钥时，生成的密钥会输出到 `stderr`，而密文输出到 `stdout`，便于脚本分离捕获。

---

## 4. Core API 嵌入式调用示例

如需在自研 TypeScript / Node.js / 浏览器项目中复用核心加密引擎，可直接引用 `src/core/index.ts`：

```ts
import {
  resolveSenderCredentials,
  encryptMessage,
  decryptWithRecipientSecret,
  zeroize,
} from './src/core';

async function demo() {
  // 1. 留空口令自动生成 256-bit 带校验和的 Base52 随机密钥
  const creds = await resolveSenderCredentials('Alice', '');
  let ciphertext: string;
  try {
    ciphertext = await encryptMessage('机密会议纪要', creds.effectiveMasterKey, {
      ttlSeconds: 3600,
    });
  } finally {
    zeroize(creds.effectiveMasterKey);
  }

  console.log('一次性密钥:', creds.generatedKeyBase52);
  console.log('纯字母密文:', ciphertext);

  // 2. 接收端使用相同接收人名与一次性密钥解密（自动跳过 PBKDF2）
  const result = await decryptWithRecipientSecret(
    ciphertext,
    'Alice',
    creds.generatedKeyBase52!
  );
  console.log('解密结果:', result.plaintext, '协议版本:', result.version);
}

void demo();
```

---

## 5. 常见错误码排查

核心层所有可预期异常均抛出 `CipherError`，包含标准 `code` 字段：

| 错误码 | 常见原因 | 排查建议 |
| :--- | :--- | :--- |
| `INVALID_FORMAT` | 密文含非 `A-Za-z` 字符、长度过短/超上限、TTL 格式无效或溢出 32 位上限 | 确认未夹杂标点或表情符号；检查复制是否完整；TTL 需在 2106 年之前 |
| `UNSUPPORTED_VERSION` | 报文协议版本不是 v1/v2，或包含未定义的保留标志位 | 确认密文确实由 `chat-cipher` 生成，或升级至最新版编译器 |
| `INVALID_KEY` | 未填写接收人/口令，或 34 字节随机密钥校验和失败 | 逐字符核对一次性随机密钥，确认未漏字、多字或误改大小写 |
| `KEY_MISMATCH` | `KeyTag` 不匹配 | 核对双方输入的**接收人名字**（区分大小写）与**口令/密钥**是否一致 |
| `INTEGRITY_FAILED` | `KeyTag` 命中但 `HMAC-SHA256` 或 `PKCS#7` 填充校验失败 | 密文在传输中被篡改，或复制粘贴时遗漏/多出了字符，请要求发送方重发 |
| `MESSAGE_EXPIRED` | 当前本地时间戳已超过密文内认证的 `ExpireAt` | 消息已按发送方设定的 TTL 过期；同时核对本机系统时钟是否准确 |
