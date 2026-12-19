import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, '..');

async function buildWeb() {
  const result = await esbuild.build({
    entryPoints: [resolve(rootDir, 'src/web/app.ts')],
    bundle: true,
    minify: true,
    format: 'iife',
    target: ['es2022', 'chrome105', 'safari16', 'firefox105'],
    write: false,
  });

  const jsCode = result.outputFiles[0]?.text ?? '';
  const cssCode = await readFile(resolve(rootDir, 'src/web/styles.css'), 'utf-8');
  const htmlTemplate = await readFile(resolve(rootDir, 'src/web/template.html'), 'utf-8');

  // Use function replacement so "$" sequences in minified JS are never interpreted as regex backreferences
  const singleFileHtml = htmlTemplate
    .replace('/* __INLINE_CSS__ */', () => cssCode)
    .replace('/* __INLINE_JS__ */', () => jsCode.replace(/<\/script>/gi, '<\\/script>'));

  const outDir = resolve(rootDir, 'dist/web');
  await mkdir(outDir, { recursive: true });
  const outPath = resolve(outDir, 'chat-compiler.html');
  await writeFile(outPath, singleFileHtml, 'utf-8');

  console.log(`Built single-file offline compiler: ${outPath} (${(singleFileHtml.length / 1024).toFixed(1)} KB)`);
}

buildWeb().catch((err) => {
  console.error(err);
  process.exit(1);
});
