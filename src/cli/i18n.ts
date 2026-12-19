export type CliLocale = 'zh' | 'en';

export interface CliMessages {
  unknownOption: (token: string) => string;
  unknownCommand: (cmd: string) => string;
  nonTtySecret: string;
  inputCancelled: string;
  helpText: string;
  promptPlaintext: string;
  errMissingPlaintext: string;
  promptSecretAutoGen: string;
  generatedKeyBanner: (recipient: string, key: string) => string;
  promptPassphrase: string;
  errMissingRecipientEncrypt: string;
  promptCiphertext: string;
  errMissingCiphertext: string;
  promptSecretForRecipient: (recipient: string) => string;
  errMissingSecret: string;
  errMissingRecipientDecrypt: string;
  wizardBanner: string;
  wizardMenu: string;
  wizardRecipient: string;
  wizardEmptyPlaintext: string;
  wizardTtlPrompt: string;
  wizardGeneratedKeyHeader: (recipient: string) => string;
  wizardCiphertextHeader: string;
  wizardSecretPrompt: string;
  wizardEmptyCiphertext: string;
  wizardDecryptSuccess: (version: number, expireAt: number) => string;
  wizardKeygenHeader: string;
  wizardInvalidChoice: string;
}

export const CLI_MESSAGES: Record<CliLocale, CliMessages> = {
  zh: {
    unknownOption: (token) => `未知选项 "${token}"，运行 "chat --help" 查看用法`,
    unknownCommand: (cmd) => `未知命令 "${cmd}"，运行 "chat --help" 查看用法`,
    nonTtySecret: '当前非交互终端，无法隐藏输入口令；请通过环境变量 CHAT_PASS 或 -p/-k 参数提供',
    inputCancelled: '已取消输入',
    helpText: `chat - 一次性本地端到端纯字母密码编译器（零落盘 · 协议 v2）

交互模式（最简）:
  chat                                    启动一次性交互向导（加密 / 解密 / 生成密钥）

极短命令:
  chat e <接收人> [明文] [-t <时长>]       加密（未传口令时隐藏输入，留空自动生成一次性密钥）
  chat d <接收人> [密文] [-j]             解密（未传口令时隐藏输入，兼容 v1/v2）
  chat k                                  生成一条一次性 256-bit 纯字母随机密钥

完整命令（兼容脚本与管道）:
  chat encrypt [明文] --to <接收人> [选项]
  chat decrypt [密文] --to <接收人> [选项]
  chat keygen

常用选项:
  -t, --ttl <时长>       消息有效期，如 10m、1h、24h、7d（默认永不过期）
  -p, --pass [口令]      指定口令或密钥（省略值时隐藏输入，也支持环境变量 CHAT_PASS）
  -k, --key <Base52密钥> 指定 256-bit 纯字母随机密钥
  --pass-prompt          强制在终端隐藏输入口令
  -j, --json             以 JSON 格式输出解密结果与元数据
  -l, --lang <zh|en>     指定界面语言（默认自动检测，也支持环境变量 CHAT_LANG）
  --                     之后的文本全部视为明文或密文（适合以 "-" 开头的内容）
`,
    promptPlaintext: '明文消息: ',
    errMissingPlaintext: '请提供需要加密的明文',
    promptSecretAutoGen: '口令/密钥（直接回车自动生成一次性随机密钥）: ',
    generatedKeyBanner: (recipient, key) =>
      `[一次性随机密钥 · 请通过另一渠道告知 ${recipient}]: ${key}`,
    promptPassphrase: '口令: ',
    errMissingRecipientEncrypt: '请提供接收人名字，如：chat e Alice "明文"',
    promptCiphertext: '纯字母密文: ',
    errMissingCiphertext: '请提供需要解密的密文',
    promptSecretForRecipient: (recipient) => `输入与 ${recipient} 约定的口令或密钥: `,
    errMissingSecret: '请提供口令或密钥（-p / -k / CHAT_PASS）',
    errMissingRecipientDecrypt: '请提供接收人名字，如：chat d Alice "<密文>"',
    wizardBanner: 'chat-cipher · 一次性本地加密工具（纯内存 / 零落盘）',
    wizardMenu: '\n请选择操作:  1) 加密  2) 解密  3) 生成一次性随机密钥  0) 退出',
    wizardRecipient: '接收人名字: ',
    wizardEmptyPlaintext: '[INVALID_FORMAT] 明文不能为空',
    wizardTtlPrompt: '有效期（如 10m / 1h / 7d，回车永不过期）: ',
    wizardGeneratedKeyHeader: (recipient) => `一次性随机密钥（请通过另一渠道告知 ${recipient}）:`,
    wizardCiphertextHeader: '纯字母密文:',
    wizardSecretPrompt: '口令或密钥: ',
    wizardEmptyCiphertext: '[INVALID_FORMAT] 密文不能为空',
    wizardDecryptSuccess: (version, expireAt) => {
      const expireNote =
        expireAt > 0 ? ` · 过期时间 ${new Date(expireAt * 1000).toLocaleString()}` : '';
      return `解密成功（v${version}${expireNote}）:`;
    },
    wizardKeygenHeader: '\n一次性 256-bit 纯字母随机密钥:',
    wizardInvalidChoice: '无效选项，请输入 1、2、3 或 0',
  },
  en: {
    unknownOption: (token) => `Unknown option "${token}". Run "chat --help" for usage.`,
    unknownCommand: (cmd) => `Unknown command "${cmd}". Run "chat --help" for usage.`,
    nonTtySecret:
      'Cannot prompt for hidden passphrase in a non-interactive terminal. Pass it via CHAT_PASS or -p/-k.',
    inputCancelled: 'Input cancelled',
    helpText: `chat - Ephemeral local end-to-end pure-letter cipher compiler (zero storage · Protocol v2)

Interactive Mode (easiest):
  chat                                       Launch interactive wizard (encrypt / decrypt / keygen)

Short Commands:
  chat e <recipient> [plaintext] [-t <ttl>]  Encrypt (prompts hidden secret; leave blank to auto-generate one-time key)
  chat d <recipient> [ciphertext] [-j]       Decrypt (prompts hidden secret; supports v1 & v2)
  chat k                                     Generate a one-time 256-bit pure-letter random key

Full Commands (script & pipe friendly):
  chat encrypt [plaintext] --to <recipient> [options]
  chat decrypt [ciphertext] --to <recipient> [options]
  chat keygen

Options:
  -t, --ttl <duration>   Message TTL, e.g. 10m, 1h, 24h, 7d (default: never expires)
  -p, --pass [secret]    Passphrase or key (omit value for hidden prompt; also supports CHAT_PASS env var)
  -k, --key <Base52Key>  256-bit pure-letter random master key
  --pass-prompt          Force hidden passphrase prompt in terminal
  -j, --json             Output decrypted result and metadata as JSON
  -l, --lang <zh|en>     Override CLI language (auto-detected by default; also supports CHAT_LANG env var)
  --                     Treat all remaining arguments as plaintext or ciphertext (useful for leading "-")
`,
    promptPlaintext: 'Plaintext message: ',
    errMissingPlaintext: 'Please provide plaintext to encrypt',
    promptSecretAutoGen: 'Passphrase/key (press Enter to auto-generate a one-time random key): ',
    generatedKeyBanner: (recipient, key) =>
      `[One-Time Random Key · share with ${recipient} via a separate channel]: ${key}`,
    promptPassphrase: 'Passphrase: ',
    errMissingRecipientEncrypt: 'Please provide a recipient name, e.g.: chat e Alice "Hello"',
    promptCiphertext: 'Pure-letter ciphertext: ',
    errMissingCiphertext: 'Please provide ciphertext to decrypt',
    promptSecretForRecipient: (recipient) => `Enter shared passphrase or key for ${recipient}: `,
    errMissingSecret: 'Please provide a passphrase or key (-p / -k / CHAT_PASS)',
    errMissingRecipientDecrypt: 'Please provide a recipient name, e.g.: chat d Alice "<ciphertext>"',
    wizardBanner: 'chat-cipher · Ephemeral local encryption tool (in-memory / zero storage)',
    wizardMenu: '\nSelect an action:  1) Encrypt  2) Decrypt  3) Generate one-time key  0) Exit',
    wizardRecipient: 'Recipient name: ',
    wizardEmptyPlaintext: '[INVALID_FORMAT] Plaintext cannot be empty',
    wizardTtlPrompt: 'TTL (e.g. 10m / 1h / 7d, press Enter for never): ',
    wizardGeneratedKeyHeader: (recipient) =>
      `One-time random key (share with ${recipient} via a separate channel):`,
    wizardCiphertextHeader: 'Pure-letter ciphertext:',
    wizardSecretPrompt: 'Passphrase or key: ',
    wizardEmptyCiphertext: '[INVALID_FORMAT] Ciphertext cannot be empty',
    wizardDecryptSuccess: (version, expireAt) => {
      const expireNote =
        expireAt > 0 ? ` · expires ${new Date(expireAt * 1000).toLocaleString()}` : '';
      return `Decrypted successfully (v${version}${expireNote}):`;
    },
    wizardKeygenHeader: '\nOne-time 256-bit pure-letter random key:',
    wizardInvalidChoice: 'Invalid choice. Please enter 1, 2, 3, or 0.',
  },
};

export function resolveCliLocale(explicit?: string): CliLocale {
  const raw = (
    explicit ||
    process.env.CHAT_LANG ||
    process.env.LC_ALL ||
    process.env.LANG ||
    ''
  )
    .trim()
    .toLowerCase();

  if (raw.startsWith('en')) {
    return 'en';
  }
  if (raw.startsWith('zh')) {
    return 'zh';
  }
  try {
    const intlLocale = Intl.DateTimeFormat().resolvedOptions().locale.toLowerCase();
    return intlLocale.startsWith('zh') ? 'zh' : 'en';
  } catch {
    return 'en';
  }
}
