import { createInterface } from 'node:readline/promises';
import {
  CipherError,
  decodeMasterKey,
  decryptMessage,
  decryptWithRecipientSecret,
  deriveMasterKeyFromPassphrase,
  encodeMasterKey,
  encryptMessage,
  generateRandomMasterKey,
  normalizeRecipientName,
  parseTtlString,
  peekPacketVersion,
  resolveSenderCredentials,
  zeroize,
} from '../core';
import { CLI_MESSAGES, CliMessages, resolveCliLocale } from './i18n';

const BOOLEAN_FLAGS = new Set(['help', 'json', 'pass-prompt']);
const SHORT_FLAG_MAP: Record<string, string> = {
  h: 'help',
  t: 'ttl',
  p: 'pass',
  k: 'key',
  j: 'json',
  l: 'lang',
};

let activeMessages: CliMessages = CLI_MESSAGES[resolveCliLocale()];

interface ParsedArgs {
  positionals: string[];
  flags: Map<string, string | boolean>;
}

function parseArgs(argv: string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags = new Map<string, string | boolean>();

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i]!;
    if (token === '--') {
      positionals.push(...argv.slice(i + 1));
      break;
    }

    if (token.startsWith('--')) {
      const eqIdx = token.indexOf('=');
      if (eqIdx !== -1) {
        flags.set(token.slice(2, eqIdx), token.slice(eqIdx + 1));
      } else {
        const key = token.slice(2);
        if (BOOLEAN_FLAGS.has(key)) {
          flags.set(key, true);
        } else {
          const next = argv[i + 1];
          if (next !== undefined && !next.startsWith('-')) {
            flags.set(key, next);
            i++;
          } else {
            flags.set(key, true);
          }
        }
      }
    } else if (token.startsWith('-') && token.length === 2) {
      const mapped = SHORT_FLAG_MAP[token[1]!];
      if (!mapped) {
        throw new CipherError('INVALID_FORMAT', activeMessages.unknownOption(token));
      }
      if (BOOLEAN_FLAGS.has(mapped)) {
        flags.set(mapped, true);
      } else {
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith('-')) {
          flags.set(mapped, next);
          i++;
        } else {
          flags.set(mapped, true);
        }
      }
    } else {
      positionals.push(token);
    }
  }

  return { positionals, flags };
}

function getStringFlag(flags: Map<string, string | boolean>, name: string): string | undefined {
  const value = flags.get(name);
  return typeof value === 'string' ? value : undefined;
}

async function readStdinIfAvailable(): Promise<string> {
  if (process.stdin.isTTY) {
    return '';
  }
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString('utf-8').replace(/\r?\n$/, '');
}

async function promptLine(promptText: string): Promise<string> {
  const rl = createInterface({
    input: process.stdin,
    output: process.stderr,
  });
  try {
    return await rl.question(promptText);
  } finally {
    rl.close();
  }
}

/**
 * Read a secret from an interactive TTY without echoing characters to the terminal.
 */
async function readSecretFromTty(promptText: string): Promise<string> {
  if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== 'function') {
    throw new CipherError('INVALID_KEY', activeMessages.nonTtySecret);
  }

  return new Promise<string>((resolve, reject) => {
    const stdin = process.stdin;
    const prevRaw = stdin.isRaw;
    let buffer = '';

    process.stderr.write(promptText);
    stdin.setRawMode(true);
    stdin.resume();

    const cleanup = () => {
      stdin.removeListener('data', onData);
      stdin.setRawMode(Boolean(prevRaw));
      stdin.pause();
    };

    const onData = (chunk: Buffer) => {
      const str = chunk.toString('utf-8');
      for (const ch of str) {
        if (ch === '\u0003') {
          cleanup();
          process.stderr.write('\n');
          reject(new CipherError('INVALID_KEY', activeMessages.inputCancelled));
          return;
        }
        if (ch === '\r' || ch === '\n') {
          cleanup();
          process.stderr.write('\n');
          resolve(buffer);
          return;
        }
        if (ch === '\u007f' || ch === '\b') {
          if (buffer.length > 0) {
            buffer = buffer.slice(0, -1);
          }
          continue;
        }
        buffer += ch;
      }
    };

    stdin.on('data', onData);
  });
}

async function resolveSecret(
  flags: Map<string, string | boolean>,
  options: { allowPromptIfTty: boolean; promptText: string }
): Promise<string | undefined> {
  const keyStr = getStringFlag(flags, 'key');
  if (keyStr !== undefined) {
    return keyStr;
  }
  const passStr = getStringFlag(flags, 'pass');
  if (passStr !== undefined) {
    return passStr;
  }
  if (flags.get('pass-prompt') === true || flags.get('pass') === true) {
    return readSecretFromTty(options.promptText);
  }
  const envPass = process.env.CHAT_PASS;
  if (envPass && envPass.length > 0) {
    return envPass;
  }
  if (options.allowPromptIfTty && process.stdin.isTTY) {
    return readSecretFromTty(options.promptText);
  }
  return undefined;
}

function printHelp(): void {
  console.log(activeMessages.helpText);
}

async function handleKeygen(): Promise<void> {
  const raw = generateRandomMasterKey();
  try {
    console.log(encodeMasterKey(raw));
  } finally {
    zeroize(raw);
  }
}

async function handleEncrypt(
  positionals: string[],
  flags: Map<string, string | boolean>
): Promise<void> {
  let to = getStringFlag(flags, 'to');
  let rest = positionals;

  if (!to && rest.length > 0) {
    to = rest[0];
    rest = rest.slice(1);
  }

  let plaintext = rest.join(' ');
  if (!plaintext) {
    plaintext = await readStdinIfAvailable();
  }
  if (!plaintext && process.stdin.isTTY) {
    plaintext = await promptLine(activeMessages.promptPlaintext);
  }
  if (!plaintext) {
    throw new CipherError('INVALID_FORMAT', activeMessages.errMissingPlaintext);
  }

  const ttlRaw = getStringFlag(flags, 'ttl');
  const ttlSeconds = ttlRaw ? parseTtlString(ttlRaw) : 0;

  let masterKey: Uint8Array | null = null;
  try {
    if (to) {
      const secret =
        (await resolveSecret(flags, {
          allowPromptIfTty: true,
          promptText: activeMessages.promptSecretAutoGen,
        })) ?? '';
      const creds = await resolveSenderCredentials(to, secret);
      masterKey = creds.effectiveMasterKey;
      if (creds.generatedKeyBase52) {
        console.error(
          activeMessages.generatedKeyBanner(creds.recipient, creds.generatedKeyBase52)
        );
      }
    } else {
      const keyStr = getStringFlag(flags, 'key');
      if (keyStr) {
        masterKey = decodeMasterKey(keyStr);
      } else {
        const secret = await resolveSecret(flags, {
          allowPromptIfTty: false,
          promptText: activeMessages.promptPassphrase,
        });
        if (secret === undefined) {
          throw new CipherError('INVALID_KEY', activeMessages.errMissingRecipientEncrypt);
        }
        masterKey = await deriveMasterKeyFromPassphrase(secret);
      }
    }

    const ciphertext = await encryptMessage(plaintext, masterKey, { ttlSeconds });
    console.log(ciphertext);
  } finally {
    zeroize(masterKey);
  }
}

async function handleDecrypt(
  positionals: string[],
  flags: Map<string, string | boolean>
): Promise<void> {
  let to = getStringFlag(flags, 'to');
  let rest = positionals;

  if (!to && rest.length > 0) {
    to = rest[0];
    rest = rest.slice(1);
  }

  let ciphertext = rest.join('');
  if (!ciphertext) {
    ciphertext = await readStdinIfAvailable();
  }
  if (!ciphertext && process.stdin.isTTY) {
    ciphertext = await promptLine(activeMessages.promptCiphertext);
  }
  if (!ciphertext.trim()) {
    throw new CipherError('INVALID_FORMAT', activeMessages.errMissingCiphertext);
  }

  let result;
  if (to) {
    const secret = await resolveSecret(flags, {
      allowPromptIfTty: true,
      promptText: activeMessages.promptSecretForRecipient(normalizeRecipientName(to)),
    });
    if (!secret) {
      throw new CipherError('INVALID_KEY', activeMessages.errMissingSecret);
    }
    result = await decryptWithRecipientSecret(ciphertext, to, secret);
  } else {
    const keyStr = getStringFlag(flags, 'key');
    if (keyStr) {
      const key = decodeMasterKey(keyStr);
      try {
        result = await decryptMessage(ciphertext, key);
      } finally {
        zeroize(key);
      }
    } else {
      const secret = await resolveSecret(flags, {
        allowPromptIfTty: false,
        promptText: activeMessages.promptPassphrase,
      });
      if (!secret) {
        throw new CipherError('INVALID_KEY', activeMessages.errMissingRecipientDecrypt);
      }
      const version = peekPacketVersion(ciphertext);
      const key = await deriveMasterKeyFromPassphrase(secret, version);
      try {
        result = await decryptMessage(ciphertext, key);
      } finally {
        zeroize(key);
      }
    }
  }

  if (flags.get('json') === true) {
    console.log(
      JSON.stringify(
        {
          plaintext: result.plaintext,
          recipient: result.keyLabel ?? null,
          epoch: result.epoch,
          expireAt: result.expireAt,
          version: result.version,
        },
        null,
        2
      )
    );
  } else {
    console.log(result.plaintext);
  }
}

async function runInteractiveWizard(): Promise<void> {
  if (!process.stdin.isTTY) {
    printHelp();
    return;
  }

  console.error(activeMessages.wizardBanner);

  while (true) {
    console.error(activeMessages.wizardMenu);
    let choice: string;
    try {
      choice = (await promptLine('> ')).trim();
    } catch {
      return;
    }

    if (choice === '0' || choice === 'q' || choice === 'exit') {
      return;
    }

    try {
      if (choice === '1' || choice === 'e') {
        const to = (await promptLine(activeMessages.wizardRecipient)).trim();
        const secret = await readSecretFromTty(activeMessages.promptSecretAutoGen);
        const plaintext = await promptLine(activeMessages.promptPlaintext);
        if (!plaintext) {
          console.error(activeMessages.wizardEmptyPlaintext);
          continue;
        }
        const ttlInput = (await promptLine(activeMessages.wizardTtlPrompt)).trim();
        const ttlSeconds = ttlInput ? parseTtlString(ttlInput) : 0;

        const creds = await resolveSenderCredentials(to, secret);
        try {
          const ciphertext = await encryptMessage(plaintext, creds.effectiveMasterKey, { ttlSeconds });
          console.error('');
          if (creds.generatedKeyBase52) {
            console.error(activeMessages.wizardGeneratedKeyHeader(creds.recipient));
            console.error(creds.generatedKeyBase52);
            console.error('');
          }
          console.error(activeMessages.wizardCiphertextHeader);
          console.log(ciphertext);
        } finally {
          zeroize(creds.effectiveMasterKey);
        }
      } else if (choice === '2' || choice === 'd') {
        const to = (await promptLine(activeMessages.wizardRecipient)).trim();
        const secret = await readSecretFromTty(activeMessages.wizardSecretPrompt);
        const ciphertext = (await promptLine(activeMessages.promptCiphertext)).trim();
        if (!ciphertext) {
          console.error(activeMessages.wizardEmptyCiphertext);
          continue;
        }
        const result = await decryptWithRecipientSecret(ciphertext, to, secret);
        console.error('');
        console.error(activeMessages.wizardDecryptSuccess(result.version, result.expireAt));
        console.log(result.plaintext);
      } else if (choice === '3' || choice === 'k') {
        console.error(activeMessages.wizardKeygenHeader);
        await handleKeygen();
      } else {
        console.error(activeMessages.wizardInvalidChoice);
      }
    } catch (err) {
      if (err instanceof CipherError) {
        console.error(`[${err.code}] ${err.message}`);
      } else {
        console.error(err instanceof Error ? err.message : String(err));
      }
    }
  }
}

async function main(): Promise<void> {
  const { positionals, flags } = parseArgs(process.argv.slice(2));
  activeMessages = CLI_MESSAGES[resolveCliLocale(getStringFlag(flags, 'lang'))];
  const command = positionals[0];

  if (flags.get('help') === true || command === 'help') {
    printHelp();
    return;
  }

  if (!command) {
    await runInteractiveWizard();
    return;
  }

  const rest = positionals.slice(1);
  switch (command) {
    case 'k':
    case 'keygen':
      await handleKeygen();
      break;
    case 'e':
    case 'enc':
    case 'encrypt':
      await handleEncrypt(rest, flags);
      break;
    case 'd':
    case 'dec':
    case 'decrypt':
      await handleDecrypt(rest, flags);
      break;
    default:
      throw new CipherError('INVALID_FORMAT', activeMessages.unknownCommand(command));
  }
}

main().catch((err: unknown) => {
  if (err instanceof CipherError) {
    console.error(`[${err.code}] ${err.message}`);
    process.exit(1);
  }
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
