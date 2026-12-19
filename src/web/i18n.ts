export type Locale = 'zh' | 'en';

export interface WebMessages {
  htmlLang: string;
  pageTitle: string;
  badgeOfflineTitle: string;
  badgeOfflineText: string;
  btnTools: string;
  btnWipe: string;
  btnWipeTitle: string;
  btnThemeDark: string;
  btnThemeLight: string;
  btnThemeAria: string;
  btnLangText: string;
  btnLangAria: string;
  tablistAria: string;
  tabEncrypt: string;
  tabDecrypt: string;
  labelRecipient: string;
  encRecipientPlaceholder: string;
  labelSecret: string;
  encSecretPlaceholder: string;
  btnShow: string;
  btnHide: string;
  labelPlaintext: string;
  encPlainPlaceholder: string;
  labelTtl: string;
  ttlOptions: Record<string, string>;
  btnEncrypt: string;
  btnEncrypting: string;
  genKeyLabel: string;
  btnCopyKey: string;
  btnGroup5: string;
  btnContinuous: string;
  btnSendToDecrypt: string;
  btnCopyCipher: string;
  decRecipientPlaceholder: string;
  decSecretPlaceholder: string;
  labelCiphertext: string;
  decCipherMeta: string;
  decCipherPlaceholder: string;
  btnDecrypt: string;
  btnDecrypting: string;
  btnBurnDec: string;
  btnCopyPlain: string;
  footerNote: string;
  toolsTitle: string;
  btnClose: string;
  toolGenKeyLabel: string;
  btnRegen: string;
  btnCopy: string;
  toolInspectLabel: string;
  btnClear: string;
  toolPacketPlaceholder: string;
  chipAutoGen: string;
  chipRequired: string;
  chipV2Key: string;
  chipV1Key: string;
  chipBadChecksum: string;
  chipPassphrase: string;
  chipShortPassphrase: string;
  telemetryZero: string;
  telemetryFormat: (bytes: number, estChars: number, sms: number) => string;
  encResultMeta: (chars: number, sms: number, ttlLabel: string) => string;
  decResultMeta: (version: number, keyLabel: string | undefined, expireAt: number) => string;
  errEmptyPlaintext: string;
  errEmptyCiphertext: string;
  toastEncrypted: string;
  toastDecrypted: string;
  toastCipherCopied: string;
  toastKeyCopied: string;
  toastPlainCopied: string;
  toastCopyFailed: string;
  toastCopyFailedShort: string;
  toastLoadedDecrypt: string;
  toastBurnedDec: string;
  toastWipedAll: string;
  envAlertNoCrypto: string;
  initFailedPrefix: string;
  inspectStatus: string;
  inspectTooShort: (bytes: number) => string;
  inspectUnsupportedVersion: (v: number) => string;
  inspectIncomplete: (v: number, bytes: number) => string;
  inspectProtocol: string;
  inspectProtocolValue: (v: number, isV1: boolean) => string;
  inspectTtlFlag: string;
  inspectTtlV1: (ts: number) => string;
  inspectTtlV2: string;
  inspectTtlNever: string;
  inspectEpoch: string;
  inspectKeyTag: string;
  inspectSizeLabel: string;
  inspectCharsLabel: string;
  inspectCharsValue: (chars: number, sms: number) => string;
  inspectParseError: string;
}

export const WEB_MESSAGES: Record<Locale, WebMessages> = {
  zh: {
    htmlLang: 'zh-CN',
    pageTitle: 'chat-cipher — 一次性离线加密工具',
    badgeOfflineTitle: 'CSP 强制禁止任何网络连接，且不向浏览器写入任何本地存储',
    badgeOfflineText: '纯内存 · 零存储 · 离线',
    btnTools: '工具',
    btnWipe: '清屏',
    btnWipeTitle: '立即清空页面内所有口令、明文与密文',
    btnThemeDark: '暗色',
    btnThemeLight: '浅色',
    btnThemeAria: '切换主题',
    btnLangText: 'EN',
    btnLangAria: 'Switch to English',
    tablistAria: '加解密模式',
    tabEncrypt: '加密消息',
    tabDecrypt: '解密消息',
    labelRecipient: '接收人',
    encRecipientPlaceholder: '例如：Alice（双方一致）',
    labelSecret: '口令或密钥',
    encSecretPlaceholder: '留空生成一次性随机密钥',
    btnShow: '显示',
    btnHide: '隐藏',
    labelPlaintext: '明文消息',
    encPlainPlaceholder: '输入要加密的内容…（快捷键 Ctrl+Enter 立即加密）',
    labelTtl: '有效期',
    ttlOptions: {
      '0': '永不过期',
      '600': '10 分钟',
      '3600': '1 小时',
      '86400': '24 小时',
      '604800': '7 天',
    },
    btnEncrypt: '加密生成密文',
    btnEncrypting: '加密中…',
    genKeyLabel: '一次性随机密钥（请通过另一渠道告知对方）',
    btnCopyKey: '复制密钥',
    btnGroup5: '5 位分组',
    btnContinuous: '连续显示',
    btnSendToDecrypt: '填入解密校验',
    btnCopyCipher: '复制密文',
    decRecipientPlaceholder: '与发送方保持一致',
    decSecretPlaceholder: '输入约定口令或一次性密钥',
    labelCiphertext: '纯字母密文',
    decCipherMeta: '自动忽略空格与换行',
    decCipherPlaceholder: '粘贴纯字母 Base52 密文…（快捷键 Ctrl+Enter 立即解密）',
    btnDecrypt: '解密还原明文',
    btnDecrypting: '解密中…',
    btnBurnDec: '阅后清空',
    btnCopyPlain: '复制明文',
    footerNote:
      'AES-256-CTR · 独立 HMAC-SHA256 · PBKDF2-SHA512 (310,000) · 16B 长度填充 · 刷新页面即清空内存数据',
    toolsTitle: '一次性密钥与密文工具',
    btnClose: '关闭',
    toolGenKeyLabel: '生成一次性 256-bit 纯字母随机密钥',
    btnRegen: '重新生成',
    btnCopy: '复制',
    toolInspectLabel: '密文结构解析（无需密钥）',
    btnClear: '清空',
    toolPacketPlaceholder: '粘贴 Base52 密文，查看协议版本、时间窗、TTL 标记与字节结构…',
    chipAutoGen: '留空自动生成',
    chipRequired: '必填',
    chipV2Key: 'v2 随机密钥',
    chipV1Key: 'v1 随机密钥',
    chipBadChecksum: '密钥校验失败',
    chipPassphrase: '口令模式',
    chipShortPassphrase: '短口令',
    telemetryZero: '0 字节',
    telemetryFormat: (bytes, estChars, sms) =>
      `${bytes} 字节 · 约 ${estChars} 字母 (${sms} 条短信)`,
    encResultMeta: (chars, sms, ttlLabel) =>
      `纯字母密文 · ${chars} 字符 (${sms} 条短信)${ttlLabel ? ` · 有效期 ${ttlLabel}` : ''}`,
    decResultMeta: (version, keyLabel, expireAt) => {
      const expireText =
        expireAt > 0
          ? ` · 过期时间 ${new Date(expireAt * 1000).toLocaleString()}`
          : ' · 永不过期';
      return `解密成功 · v${version}${keyLabel ? ` · ${keyLabel}` : ''}${expireText}`;
    },
    errEmptyPlaintext: '请输入需要加密的明文消息',
    errEmptyCiphertext: '请粘贴需要解密的纯字母密文',
    toastEncrypted: '加密完成',
    toastDecrypted: '解密成功',
    toastCipherCopied: '密文已复制',
    toastKeyCopied: '一次性随机密钥已复制',
    toastPlainCopied: '明文已复制',
    toastCopyFailed: '复制失败，请手动选中复制',
    toastCopyFailedShort: '复制失败',
    toastLoadedDecrypt: '已填入解密面板，可直接点击解密校验',
    toastBurnedDec: '已清空解密结果与口令',
    toastWipedAll: '已清空所有内存与输入',
    envAlertNoCrypto:
      '当前浏览器上下文未开放 Web Crypto API (crypto.subtle)，请使用现代浏览器（Chrome / Edge / Safari / Firefox）打开 dist/web/chat-compiler.html，或在 localhost / HTTPS 下打开。',
    initFailedPrefix: '初始化失败：',
    inspectStatus: '状态',
    inspectTooShort: (bytes) => `长度过短（${bytes} 字节）`,
    inspectUnsupportedVersion: (v) => `不支持的版本 v${v}`,
    inspectIncomplete: (v, bytes) => `v${v} 报文不完整（${bytes} 字节）`,
    inspectProtocol: '协议版本',
    inspectProtocolValue: (v, isV1) =>
      `v${v}${isV1 ? ' (历史兼容)' : ' (16B 填充 + 隐藏 TTL)'}`,
    inspectTtlFlag: 'TTL 标记',
    inspectTtlV1: (ts) => `明文过期时间 ${new Date(ts * 1000).toLocaleString()}`,
    inspectTtlV2: '已加密隐藏在载荷内',
    inspectTtlNever: '永不过期',
    inspectEpoch: 'Epoch 时间窗',
    inspectKeyTag: 'KeyTag',
    inspectSizeLabel: '总字节 / 载荷',
    inspectCharsLabel: '字符数 / 短信',
    inspectCharsValue: (chars, sms) => `${chars} 字符 (${sms} 条)`,
    inspectParseError: '解析失败',
  },
  en: {
    htmlLang: 'en',
    pageTitle: 'chat-cipher — Ephemeral Offline Cipher Compiler',
    badgeOfflineTitle:
      'CSP blocks all network requests and nothing is written to browser storage',
    badgeOfflineText: 'In-Memory · Zero Storage · Offline',
    btnTools: 'Tools',
    btnWipe: 'Wipe',
    btnWipeTitle: 'Immediately clear all passphrases, plaintexts, and ciphertexts',
    btnThemeDark: 'Dark',
    btnThemeLight: 'Light',
    btnThemeAria: 'Toggle theme',
    btnLangText: '中文',
    btnLangAria: '切换为简体中文',
    tablistAria: 'Cipher mode',
    tabEncrypt: 'Encrypt',
    tabDecrypt: 'Decrypt',
    labelRecipient: 'Recipient',
    encRecipientPlaceholder: 'e.g. Alice (must match both sides)',
    labelSecret: 'Passphrase or Key',
    encSecretPlaceholder: 'Leave blank for a one-time random key',
    btnShow: 'Show',
    btnHide: 'Hide',
    labelPlaintext: 'Plaintext Message',
    encPlainPlaceholder: 'Type your message to encrypt… (Ctrl+Enter to encrypt)',
    labelTtl: 'Expires',
    ttlOptions: {
      '0': 'Never',
      '600': '10 minutes',
      '3600': '1 hour',
      '86400': '24 hours',
      '604800': '7 days',
    },
    btnEncrypt: 'Encrypt Message',
    btnEncrypting: 'Encrypting…',
    genKeyLabel: 'One-Time Random Key (share via a separate channel)',
    btnCopyKey: 'Copy Key',
    btnGroup5: 'Group by 5',
    btnContinuous: 'Continuous',
    btnSendToDecrypt: 'Verify in Decrypt',
    btnCopyCipher: 'Copy Ciphertext',
    decRecipientPlaceholder: 'Must match sender',
    decSecretPlaceholder: 'Shared passphrase or one-time key',
    labelCiphertext: 'Pure-Letter Ciphertext',
    decCipherMeta: 'Spaces & line breaks ignored',
    decCipherPlaceholder: 'Paste pure-letter Base52 ciphertext… (Ctrl+Enter to decrypt)',
    btnDecrypt: 'Decrypt Message',
    btnDecrypting: 'Decrypting…',
    btnBurnDec: 'Burn After Reading',
    btnCopyPlain: 'Copy Plaintext',
    footerNote:
      'AES-256-CTR · Independent HMAC-SHA256 · PBKDF2-SHA512 (310,000) · 16B Padding · Refreshing wipes all memory',
    toolsTitle: 'Key Generator & Packet Inspector',
    btnClose: 'Close',
    toolGenKeyLabel: 'One-Time 256-bit Pure-Letter Random Key',
    btnRegen: 'Regenerate',
    btnCopy: 'Copy',
    toolInspectLabel: 'Packet Structure Inspector (no key required)',
    btnClear: 'Clear',
    toolPacketPlaceholder:
      'Paste Base52 ciphertext to inspect protocol version, epoch, TTL flag, and byte layout…',
    chipAutoGen: 'Auto-generate if empty',
    chipRequired: 'Required',
    chipV2Key: 'v2 Random Key',
    chipV1Key: 'v1 Random Key',
    chipBadChecksum: 'Invalid Key Checksum',
    chipPassphrase: 'Passphrase',
    chipShortPassphrase: 'Short Passphrase',
    telemetryZero: '0 bytes',
    telemetryFormat: (bytes, estChars, sms) =>
      `${bytes} B · ~${estChars} letters (${sms} SMS)`,
    encResultMeta: (chars, sms, ttlLabel) =>
      `Pure-Letter Ciphertext · ${chars} chars (${sms} SMS)${ttlLabel ? ` · TTL ${ttlLabel}` : ''}`,
    decResultMeta: (version, keyLabel, expireAt) => {
      const expireText =
        expireAt > 0
          ? ` · Expires ${new Date(expireAt * 1000).toLocaleString()}`
          : ' · Never expires';
      return `Decrypted · v${version}${keyLabel ? ` · ${keyLabel}` : ''}${expireText}`;
    },
    errEmptyPlaintext: 'Please enter a plaintext message to encrypt',
    errEmptyCiphertext: 'Please paste the pure-letter ciphertext to decrypt',
    toastEncrypted: 'Encrypted',
    toastDecrypted: 'Decrypted',
    toastCipherCopied: 'Ciphertext copied',
    toastKeyCopied: 'One-time random key copied',
    toastPlainCopied: 'Plaintext copied',
    toastCopyFailed: 'Copy failed — please select manually',
    toastCopyFailedShort: 'Copy failed',
    toastLoadedDecrypt: 'Loaded into Decrypt tab for verification',
    toastBurnedDec: 'Decrypted output and secret cleared',
    toastWipedAll: 'All memory and inputs wiped',
    envAlertNoCrypto:
      'Web Crypto API (crypto.subtle) is unavailable in this browser context. Please open dist/web/chat-compiler.html in a modern browser (Chrome, Edge, Safari, or Firefox) or over localhost / HTTPS.',
    initFailedPrefix: 'Initialization failed: ',
    inspectStatus: 'Status',
    inspectTooShort: (bytes) => `Too short (${bytes} B)`,
    inspectUnsupportedVersion: (v) => `Unsupported version v${v}`,
    inspectIncomplete: (v, bytes) => `Incomplete v${v} packet (${bytes} B)`,
    inspectProtocol: 'Protocol',
    inspectProtocolValue: (v, isV1) =>
      `v${v}${isV1 ? ' (Legacy)' : ' (16B Padding + Hidden TTL)'}`,
    inspectTtlFlag: 'TTL Flag',
    inspectTtlV1: (ts) => `Plaintext expiry ${new Date(ts * 1000).toLocaleString()}`,
    inspectTtlV2: 'Encrypted inside payload',
    inspectTtlNever: 'Never expires',
    inspectEpoch: 'Epoch Window',
    inspectKeyTag: 'KeyTag',
    inspectSizeLabel: 'Total / Payload',
    inspectCharsLabel: 'Chars / SMS',
    inspectCharsValue: (chars, sms) => `${chars} chars (${sms} SMS)`,
    inspectParseError: 'Parse Error',
  },
};

export function detectBrowserLocale(): Locale {
  const lang = (typeof navigator !== 'undefined' ? navigator.language : '').toLowerCase();
  return lang.startsWith('zh') ? 'zh' : 'en';
}
