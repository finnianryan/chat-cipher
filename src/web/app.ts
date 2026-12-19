import {
  CipherError,
  FLAG_HAS_TTL,
  MAC_BYTES,
  NONCE_BYTES,
  PADDING_BLOCK_BYTES,
  PROTOCOL_VERSION_V1,
  PROTOCOL_VERSION_V2,
  V1_HEADER_BYTES,
  V1_MIN_PACKET_BYTES,
  V2_HEADER_BYTES,
  V2_MIN_PACKET_BYTES,
  decodeBase52,
  decryptWithRecipientSecret,
  encodeMasterKey,
  encryptMessage,
  generateRandomMasterKey,
  inspectMasterKeyInput,
  resolveSenderCredentials,
  zeroize,
} from '../core';
import { Locale, WEB_MESSAGES, WebMessages, detectBrowserLocale } from './i18n';

const TEXT_ENCODER = new TextEncoder();

interface EphemeralState {
  locale: Locale;
  activeTab: 'encrypt' | 'decrypt';
  groupedCipher: boolean;
  lastCiphertext: string;
  lastGeneratedKey: string;
  lastRecipient: string;
  lastPlaintext: string;
  lastEncTtlSeconds: number;
  lastDecVersion: number;
  lastDecKeyLabel?: string;
  lastDecExpireAt: number;
  darkTheme: boolean;
}

const state: EphemeralState = {
  locale: detectBrowserLocale(),
  activeTab: 'encrypt',
  groupedCipher: false,
  lastCiphertext: '',
  lastGeneratedKey: '',
  lastRecipient: '',
  lastPlaintext: '',
  lastEncTtlSeconds: 0,
  lastDecVersion: PROTOCOL_VERSION_V2,
  lastDecKeyLabel: undefined,
  lastDecExpireAt: 0,
  darkTheme: false,
};

function msg(): WebMessages {
  return WEB_MESSAGES[state.locale];
}

function $<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) {
    throw new Error(`Missing element #${id}`);
  }
  return el as T;
}

function showToast(message: string, kind: 'ok' | 'err' = 'ok'): void {
  const stack = $<HTMLDivElement>('toast-stack');
  const toast = document.createElement('div');
  toast.className = kind === 'err' ? 'toast err' : 'toast';
  toast.textContent = message;
  stack.appendChild(toast);
  window.setTimeout(() => toast.remove(), 2400);
}

function formatError(err: unknown): string {
  if (err instanceof CipherError) {
    return `[${err.code}] ${err.message}`;
  }
  return err instanceof Error ? err.message : String(err);
}

function setError(id: string, message: string | null): void {
  const box = $<HTMLDivElement>(id);
  if (!message) {
    box.classList.add('hidden');
    box.textContent = '';
    return;
  }
  box.textContent = message;
  box.classList.remove('hidden');
}

async function copyText(text: string): Promise<boolean> {
  if (!text) return false;
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fallback below for file:// origins
    }
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.top = '-9999px';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  ta.setSelectionRange(0, ta.value.length);
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } catch {
    ok = false;
  }
  document.body.removeChild(ta);
  return ok;
}

function formatGrouped(text: string, size = 5): string {
  return text.replace(new RegExp(`(.{${size}})`, 'g'), '$1 ').trim();
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function switchTab(tab: 'encrypt' | 'decrypt'): void {
  state.activeTab = tab;
  const encTab = $<HTMLButtonElement>('tab-encrypt');
  const decTab = $<HTMLButtonElement>('tab-decrypt');
  const encPane = $<HTMLElement>('pane-encrypt');
  const decPane = $<HTMLElement>('pane-decrypt');

  const isEnc = tab === 'encrypt';
  encTab.classList.toggle('active', isEnc);
  encTab.setAttribute('aria-selected', String(isEnc));
  decTab.classList.toggle('active', !isEnc);
  decTab.setAttribute('aria-selected', String(!isEnc));
  encPane.classList.toggle('active', isEnc);
  decPane.classList.toggle('active', !isEnc);
}

function updateSecretChip(inputId: string, chipId: string, allowEmpty: boolean): void {
  const m = msg();
  const val = $<HTMLInputElement>(inputId).value.trim();
  const chip = $<HTMLSpanElement>(chipId);
  chip.className = 'hint-chip';

  if (!val) {
    chip.textContent = allowEmpty ? m.chipAutoGen : m.chipRequired;
    return;
  }

  const inspected = inspectMasterKeyInput(val);
  if (inspected.status === 'valid') {
    zeroize(inspected.key);
    chip.classList.add('ok');
    chip.textContent = inspected.format === 'v2-checksummed' ? m.chipV2Key : m.chipV1Key;
    return;
  }

  if (inspected.status === 'corrupted-key') {
    chip.classList.add('err');
    chip.textContent = m.chipBadChecksum;
    return;
  }

  chip.classList.add(val.length >= 10 ? 'ok' : 'warn');
  chip.textContent = val.length >= 10 ? m.chipPassphrase : m.chipShortPassphrase;
}

function updatePlaintextTelemetry(): void {
  const m = msg();
  const text = $<HTMLTextAreaElement>('enc-plain').value;
  const bytes = TEXT_ENCODER.encode(text).length;
  const padded = bytes + (PADDING_BLOCK_BYTES - (bytes % PADDING_BLOCK_BYTES));
  const estPacketBytes = V2_HEADER_BYTES + padded + MAC_BYTES;
  const estChars = Math.ceil(estPacketBytes * 1.404);
  const smsSegments = Math.max(1, Math.ceil(estChars / 160));
  $<HTMLSpanElement>('enc-telemetry').textContent =
    bytes === 0 ? m.telemetryZero : m.telemetryFormat(bytes, estChars, smsSegments);
}

function renderCipherOutput(): void {
  const m = msg();
  const out = $<HTMLDivElement>('enc-cipher-output');
  out.textContent = state.groupedCipher
    ? formatGrouped(state.lastCiphertext, 5)
    : state.lastCiphertext;
  $<HTMLButtonElement>('btn-toggle-group').textContent = state.groupedCipher
    ? m.btnContinuous
    : m.btnGroup5;
}

function renderDynamicMetadata(): void {
  const m = msg();
  if (state.lastCiphertext) {
    const smsCount = Math.max(1, Math.ceil(state.lastCiphertext.length / 160));
    const ttlLabel =
      state.lastEncTtlSeconds > 0
        ? (m.ttlOptions[String(state.lastEncTtlSeconds)] ?? '')
        : '';
    $<HTMLSpanElement>('enc-result-meta').textContent = m.encResultMeta(
      state.lastCiphertext.length,
      smsCount,
      ttlLabel
    );
  }
  if (state.lastPlaintext) {
    $<HTMLSpanElement>('dec-result-meta').textContent = m.decResultMeta(
      state.lastDecVersion,
      state.lastDecKeyLabel,
      state.lastDecExpireAt
    );
  }
}

function applyLocale(): void {
  const m = msg();
  document.documentElement.lang = m.htmlLang;
  document.title = m.pageTitle;

  $<HTMLSpanElement>('badge-offline').title = m.badgeOfflineTitle;
  $<HTMLSpanElement>('badge-offline-text').textContent = m.badgeOfflineText;
  $<HTMLButtonElement>('btn-open-tools').textContent = m.btnTools;
  const wipeBtn = $<HTMLButtonElement>('btn-wipe-all');
  wipeBtn.textContent = m.btnWipe;
  wipeBtn.title = m.btnWipeTitle;

  const themeBtn = $<HTMLButtonElement>('btn-theme');
  themeBtn.textContent = state.darkTheme ? m.btnThemeLight : m.btnThemeDark;
  themeBtn.setAttribute('aria-label', m.btnThemeAria);

  const langBtn = $<HTMLButtonElement>('btn-lang');
  langBtn.textContent = m.btnLangText;
  langBtn.setAttribute('aria-label', m.btnLangAria);

  $<HTMLDivElement>('mode-tablist').setAttribute('aria-label', m.tablistAria);
  $<HTMLButtonElement>('tab-encrypt').textContent = m.tabEncrypt;
  $<HTMLButtonElement>('tab-decrypt').textContent = m.tabDecrypt;

  $<HTMLLabelElement>('lbl-enc-recipient').textContent = m.labelRecipient;
  $<HTMLInputElement>('enc-recipient').placeholder = m.encRecipientPlaceholder;
  $<HTMLLabelElement>('lbl-enc-secret').textContent = m.labelSecret;
  const encSecret = $<HTMLInputElement>('enc-secret');
  encSecret.placeholder = m.encSecretPlaceholder;
  $<HTMLButtonElement>('btn-enc-secret-toggle').textContent =
    encSecret.type === 'text' ? m.btnHide : m.btnShow;

  $<HTMLLabelElement>('lbl-enc-plain').textContent = m.labelPlaintext;
  $<HTMLTextAreaElement>('enc-plain').placeholder = m.encPlainPlaceholder;
  $<HTMLSpanElement>('lbl-enc-ttl').textContent = m.labelTtl;
  const ttlSelect = $<HTMLSelectElement>('enc-ttl');
  for (const opt of Array.from(ttlSelect.options)) {
    const label = m.ttlOptions[opt.value];
    if (label) {
      opt.textContent = label;
    }
  }
  const encBtn = $<HTMLButtonElement>('btn-encrypt');
  if (!encBtn.disabled) {
    encBtn.textContent = m.btnEncrypt;
  }

  $<HTMLSpanElement>('lbl-gen-key').textContent = m.genKeyLabel;
  $<HTMLButtonElement>('btn-copy-gen-key').textContent = m.btnCopyKey;
  $<HTMLButtonElement>('btn-send-to-decrypt').textContent = m.btnSendToDecrypt;
  $<HTMLButtonElement>('btn-copy-cipher').textContent = m.btnCopyCipher;

  $<HTMLLabelElement>('lbl-dec-recipient').textContent = m.labelRecipient;
  $<HTMLInputElement>('dec-recipient').placeholder = m.decRecipientPlaceholder;
  $<HTMLLabelElement>('lbl-dec-secret').textContent = m.labelSecret;
  const decSecret = $<HTMLInputElement>('dec-secret');
  decSecret.placeholder = m.decSecretPlaceholder;
  $<HTMLButtonElement>('btn-dec-secret-toggle').textContent =
    decSecret.type === 'text' ? m.btnHide : m.btnShow;

  $<HTMLLabelElement>('lbl-dec-cipher').textContent = m.labelCiphertext;
  $<HTMLSpanElement>('lbl-dec-cipher-meta').textContent = m.decCipherMeta;
  $<HTMLTextAreaElement>('dec-cipher').placeholder = m.decCipherPlaceholder;
  const decBtn = $<HTMLButtonElement>('btn-decrypt');
  if (!decBtn.disabled) {
    decBtn.textContent = m.btnDecrypt;
  }
  $<HTMLButtonElement>('btn-burn-dec').textContent = m.btnBurnDec;
  $<HTMLButtonElement>('btn-copy-plain').textContent = m.btnCopyPlain;

  $<HTMLElement>('foot-note').textContent = m.footerNote;
  $<HTMLHeadingElement>('tools-title').textContent = m.toolsTitle;
  const closeToolsBtn = $<HTMLButtonElement>('btn-close-tools');
  closeToolsBtn.textContent = m.btnClose;
  closeToolsBtn.setAttribute('aria-label', m.btnClose);
  $<HTMLSpanElement>('lbl-tool-gen-key').textContent = m.toolGenKeyLabel;
  $<HTMLButtonElement>('btn-tool-regen').textContent = m.btnRegen;
  $<HTMLButtonElement>('btn-tool-copy-key').textContent = m.btnCopy;
  $<HTMLSpanElement>('lbl-tool-inspect').textContent = m.toolInspectLabel;
  $<HTMLButtonElement>('btn-tool-clear').textContent = m.btnClear;
  $<HTMLTextAreaElement>('tool-packet-input').placeholder = m.toolPacketPlaceholder;

  if (!globalThis.crypto?.subtle) {
    const alertBox = $<HTMLDivElement>('env-alert');
    alertBox.textContent = m.envAlertNoCrypto;
  }

  updateSecretChip('enc-secret', 'enc-secret-chip', true);
  updateSecretChip('dec-secret', 'dec-secret-chip', false);
  updatePlaintextTelemetry();
  renderCipherOutput();
  renderDynamicMetadata();
  if ($<HTMLTextAreaElement>('tool-packet-input').value.trim()) {
    inspectPacket();
  }
}

async function handleEncrypt(): Promise<void> {
  const m = msg();
  setError('enc-error', null);
  const recipient = $<HTMLInputElement>('enc-recipient').value;
  const secret = $<HTMLInputElement>('enc-secret').value;
  const plaintext = $<HTMLTextAreaElement>('enc-plain').value;
  const ttlSeconds = Number($<HTMLSelectElement>('enc-ttl').value) || 0;

  if (!plaintext) {
    setError('enc-error', m.errEmptyPlaintext);
    $<HTMLTextAreaElement>('enc-plain').focus();
    return;
  }

  const btn = $<HTMLButtonElement>('btn-encrypt');
  btn.disabled = true;
  btn.textContent = m.btnEncrypting;

  let effectiveKey: Uint8Array | null = null;
  try {
    const creds = await resolveSenderCredentials(recipient, secret);
    effectiveKey = creds.effectiveMasterKey;

    const ciphertext = await encryptMessage(plaintext, effectiveKey, { ttlSeconds });
    state.lastCiphertext = ciphertext;
    state.lastGeneratedKey = creds.generatedKeyBase52 ?? '';
    state.lastRecipient = creds.recipient;
    state.lastEncTtlSeconds = ttlSeconds;

    const genBox = $<HTMLDivElement>('enc-generated-key-box');
    if (creds.generatedKeyBase52) {
      $<HTMLDivElement>('enc-generated-key').textContent = creds.generatedKeyBase52;
      genBox.classList.remove('hidden');
    } else {
      $<HTMLDivElement>('enc-generated-key').textContent = '';
      genBox.classList.add('hidden');
    }

    renderDynamicMetadata();
    renderCipherOutput();
    $<HTMLDivElement>('enc-result').classList.remove('hidden');
    showToast(msg().toastEncrypted);
  } catch (err) {
    setError('enc-error', formatError(err));
  } finally {
    zeroize(effectiveKey);
    btn.disabled = false;
    btn.textContent = msg().btnEncrypt;
  }
}

async function handleDecrypt(): Promise<void> {
  const m = msg();
  setError('dec-error', null);
  const recipient = $<HTMLInputElement>('dec-recipient').value;
  const secret = $<HTMLInputElement>('dec-secret').value;
  const ciphertext = $<HTMLTextAreaElement>('dec-cipher').value.trim();

  if (!ciphertext) {
    setError('dec-error', m.errEmptyCiphertext);
    $<HTMLTextAreaElement>('dec-cipher').focus();
    return;
  }

  const btn = $<HTMLButtonElement>('btn-decrypt');
  btn.disabled = true;
  btn.textContent = m.btnDecrypting;

  try {
    const result = await decryptWithRecipientSecret(ciphertext, recipient, secret);
    state.lastPlaintext = result.plaintext;
    state.lastDecVersion = result.version;
    state.lastDecKeyLabel = result.keyLabel;
    state.lastDecExpireAt = result.expireAt;

    renderDynamicMetadata();
    $<HTMLDivElement>('dec-plain-output').textContent = result.plaintext;
    $<HTMLDivElement>('dec-result').classList.remove('hidden');
    showToast(msg().toastDecrypted);
  } catch (err) {
    $<HTMLDivElement>('dec-result').classList.add('hidden');
    setError('dec-error', formatError(err));
  } finally {
    btn.disabled = false;
    btn.textContent = msg().btnDecrypt;
  }
}

function wipeAllSensitiveState(): void {
  state.lastCiphertext = '';
  state.lastGeneratedKey = '';
  state.lastRecipient = '';
  state.lastPlaintext = '';
  state.lastEncTtlSeconds = 0;
  state.lastDecKeyLabel = undefined;
  state.lastDecExpireAt = 0;

  $<HTMLInputElement>('enc-recipient').value = '';
  $<HTMLInputElement>('enc-secret').value = '';
  $<HTMLTextAreaElement>('enc-plain').value = '';
  $<HTMLSelectElement>('enc-ttl').value = '0';
  $<HTMLDivElement>('enc-cipher-output').textContent = '';
  $<HTMLDivElement>('enc-generated-key').textContent = '';
  $<HTMLDivElement>('enc-generated-key-box').classList.add('hidden');
  $<HTMLDivElement>('enc-result').classList.add('hidden');
  setError('enc-error', null);

  $<HTMLInputElement>('dec-recipient').value = '';
  $<HTMLInputElement>('dec-secret').value = '';
  $<HTMLTextAreaElement>('dec-cipher').value = '';
  $<HTMLDivElement>('dec-plain-output').textContent = '';
  $<HTMLDivElement>('dec-result').classList.add('hidden');
  setError('dec-error', null);

  $<HTMLTextAreaElement>('tool-packet-input').value = '';
  $<HTMLDivElement>('tool-inspect-grid').textContent = '';

  updateSecretChip('enc-secret', 'enc-secret-chip', true);
  updateSecretChip('dec-secret', 'dec-secret-chip', false);
  updatePlaintextTelemetry();
  showToast(msg().toastWipedAll);
}

function regenerateToolKey(): void {
  const raw = generateRandomMasterKey();
  try {
    $<HTMLDivElement>('tool-key-output').textContent = encodeMasterKey(raw);
  } finally {
    zeroize(raw);
  }
}

function inspectPacket(): void {
  const m = msg();
  const grid = $<HTMLDivElement>('tool-inspect-grid');
  grid.textContent = '';
  const raw = $<HTMLTextAreaElement>('tool-packet-input').value.trim();
  if (!raw) return;

  const addItem = (k: string, v: string) => {
    const item = document.createElement('div');
    item.className = 'inspect-item';
    const span = document.createElement('span');
    span.textContent = k;
    const strong = document.createElement('strong');
    strong.textContent = v;
    item.append(span, strong);
    grid.appendChild(item);
  };

  try {
    const cleaned = raw.replace(/\s+/g, '');
    const bytes = decodeBase52(cleaned);
    if (bytes.length < V1_MIN_PACKET_BYTES) {
      addItem(m.inspectStatus, m.inspectTooShort(bytes.length));
      return;
    }

    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const vf = view.getUint8(0);
    const version = (vf >> 4) & 0x0f;
    const flags = vf & 0x0f;
    const hasTtl = (flags & FLAG_HAS_TTL) !== 0;

    if (version !== PROTOCOL_VERSION_V1 && version !== PROTOCOL_VERSION_V2) {
      addItem(m.inspectStatus, m.inspectUnsupportedVersion(version));
      return;
    }

    const isV1 = version === PROTOCOL_VERSION_V1;
    const headerLen = isV1 ? V1_HEADER_BYTES : V2_HEADER_BYTES;
    const minLen = isV1 ? V1_MIN_PACKET_BYTES : V2_MIN_PACKET_BYTES;
    if (bytes.length < minLen) {
      addItem(m.inspectStatus, m.inspectIncomplete(version, bytes.length));
      return;
    }

    const epoch = view.getUint32(1, false);
    const nonceOffset = isV1 ? 9 : 5;
    const keyTag = bytes.subarray(nonceOffset + NONCE_BYTES, headerLen);
    const payloadLen = bytes.length - headerLen - MAC_BYTES;

    addItem(m.inspectProtocol, m.inspectProtocolValue(version, isV1));
    addItem(
      m.inspectTtlFlag,
      hasTtl
        ? isV1
          ? m.inspectTtlV1(view.getUint32(5, false))
          : m.inspectTtlV2
        : m.inspectTtlNever
    );
    addItem(m.inspectEpoch, String(epoch));
    addItem(m.inspectKeyTag, toHex(keyTag));
    addItem(m.inspectSizeLabel, `${bytes.length} B / ${payloadLen} B`);
    addItem(
      m.inspectCharsLabel,
      m.inspectCharsValue(cleaned.length, Math.max(1, Math.ceil(cleaned.length / 160)))
    );
  } catch (err) {
    addItem(m.inspectParseError, formatError(err));
  }
}

function toggleSecretVisibility(inputId: string, btnId: string): void {
  const m = msg();
  const input = $<HTMLInputElement>(inputId);
  const btn = $<HTMLButtonElement>(btnId);
  const showing = input.type === 'text';
  input.type = showing ? 'password' : 'text';
  btn.textContent = showing ? m.btnShow : m.btnHide;
}

function bindEvents(): void {
  $<HTMLButtonElement>('tab-encrypt').addEventListener('click', () => switchTab('encrypt'));
  $<HTMLButtonElement>('tab-decrypt').addEventListener('click', () => switchTab('decrypt'));

  $<HTMLInputElement>('enc-secret').addEventListener('input', () =>
    updateSecretChip('enc-secret', 'enc-secret-chip', true)
  );
  $<HTMLInputElement>('dec-secret').addEventListener('input', () =>
    updateSecretChip('dec-secret', 'dec-secret-chip', false)
  );
  $<HTMLTextAreaElement>('enc-plain').addEventListener('input', updatePlaintextTelemetry);

  $<HTMLButtonElement>('btn-enc-secret-toggle').addEventListener('click', () =>
    toggleSecretVisibility('enc-secret', 'btn-enc-secret-toggle')
  );
  $<HTMLButtonElement>('btn-dec-secret-toggle').addEventListener('click', () =>
    toggleSecretVisibility('dec-secret', 'btn-dec-secret-toggle')
  );

  $<HTMLButtonElement>('btn-encrypt').addEventListener('click', () => void handleEncrypt());
  $<HTMLButtonElement>('btn-decrypt').addEventListener('click', () => void handleDecrypt());

  $<HTMLTextAreaElement>('enc-plain').addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      e.preventDefault();
      void handleEncrypt();
    }
  });
  $<HTMLTextAreaElement>('dec-cipher').addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      e.preventDefault();
      void handleDecrypt();
    }
  });

  $<HTMLButtonElement>('btn-toggle-group').addEventListener('click', () => {
    state.groupedCipher = !state.groupedCipher;
    renderCipherOutput();
  });

  $<HTMLButtonElement>('btn-copy-cipher').addEventListener('click', async () => {
    const ok = await copyText(state.lastCiphertext);
    const m = msg();
    showToast(ok ? m.toastCipherCopied : m.toastCopyFailed, ok ? 'ok' : 'err');
  });

  $<HTMLButtonElement>('btn-copy-gen-key').addEventListener('click', async () => {
    const ok = await copyText(state.lastGeneratedKey);
    const m = msg();
    showToast(ok ? m.toastKeyCopied : m.toastCopyFailed, ok ? 'ok' : 'err');
  });

  $<HTMLButtonElement>('btn-send-to-decrypt').addEventListener('click', () => {
    if (!state.lastCiphertext) return;
    $<HTMLInputElement>('dec-recipient').value = state.lastRecipient;
    $<HTMLInputElement>('dec-secret').value =
      state.lastGeneratedKey || $<HTMLInputElement>('enc-secret').value;
    $<HTMLTextAreaElement>('dec-cipher').value = state.lastCiphertext;
    updateSecretChip('dec-secret', 'dec-secret-chip', false);
    switchTab('decrypt');
    showToast(msg().toastLoadedDecrypt);
  });

  $<HTMLButtonElement>('btn-copy-plain').addEventListener('click', async () => {
    const ok = await copyText(state.lastPlaintext);
    const m = msg();
    showToast(ok ? m.toastPlainCopied : m.toastCopyFailed, ok ? 'ok' : 'err');
  });

  $<HTMLButtonElement>('btn-burn-dec').addEventListener('click', () => {
    state.lastPlaintext = '';
    state.lastDecKeyLabel = undefined;
    state.lastDecExpireAt = 0;
    $<HTMLInputElement>('dec-secret').value = '';
    $<HTMLTextAreaElement>('dec-cipher').value = '';
    $<HTMLDivElement>('dec-plain-output').textContent = '';
    $<HTMLDivElement>('dec-result').classList.add('hidden');
    updateSecretChip('dec-secret', 'dec-secret-chip', false);
    setError('dec-error', null);
    showToast(msg().toastBurnedDec);
  });

  $<HTMLButtonElement>('btn-wipe-all').addEventListener('click', wipeAllSensitiveState);

  $<HTMLButtonElement>('btn-theme').addEventListener('click', () => {
    state.darkTheme = !state.darkTheme;
    document.documentElement.dataset.theme = state.darkTheme ? 'dark' : 'light';
    const m = msg();
    $<HTMLButtonElement>('btn-theme').textContent = state.darkTheme
      ? m.btnThemeLight
      : m.btnThemeDark;
  });

  $<HTMLButtonElement>('btn-lang').addEventListener('click', () => {
    state.locale = state.locale === 'zh' ? 'en' : 'zh';
    applyLocale();
  });

  // Tools modal
  const modal = $<HTMLDivElement>('tools-modal');
  const closeModal = () => modal.classList.add('hidden');
  $<HTMLButtonElement>('btn-open-tools').addEventListener('click', () => {
    regenerateToolKey();
    modal.classList.remove('hidden');
  });
  $<HTMLButtonElement>('btn-close-tools').addEventListener('click', closeModal);
  modal.addEventListener('click', (e) => {
    if (e.target === modal) closeModal();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !modal.classList.contains('hidden')) {
      closeModal();
    }
  });

  $<HTMLButtonElement>('btn-tool-regen').addEventListener('click', regenerateToolKey);
  $<HTMLButtonElement>('btn-tool-copy-key').addEventListener('click', async () => {
    const key = $<HTMLDivElement>('tool-key-output').textContent ?? '';
    const ok = await copyText(key);
    const m = msg();
    showToast(ok ? m.toastKeyCopied : m.toastCopyFailedShort, ok ? 'ok' : 'err');
  });
  $<HTMLTextAreaElement>('tool-packet-input').addEventListener('input', inspectPacket);
  $<HTMLButtonElement>('btn-tool-clear').addEventListener('click', () => {
    $<HTMLTextAreaElement>('tool-packet-input').value = '';
    $<HTMLDivElement>('tool-inspect-grid').textContent = '';
  });
}

function init(): void {
  const alertBox = $<HTMLDivElement>('env-alert');
  if (!globalThis.crypto?.subtle) {
    alertBox.textContent = msg().envAlertNoCrypto;
    alertBox.classList.remove('hidden');
  }
  bindEvents();
  applyLocale();
}

try {
  init();
} catch (err) {
  const box = document.getElementById('env-alert');
  if (box) {
    box.textContent = `${msg().initFailedPrefix}${formatError(err)}`;
    box.classList.remove('hidden');
  }
}
