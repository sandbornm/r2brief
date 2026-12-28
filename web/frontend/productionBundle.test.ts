import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import ts from 'typescript';
import { describe, expect, it, vi } from 'vitest';

const root = process.cwd();
const viteBin = path.join(root, 'node_modules', 'vite', 'bin', 'vite.js');
const PAGE_ORIGIN = 'http://127.0.0.1:5050';

function resolveSameOriginAsset(outDir: string, rawRef: string, baseUrl: string): string {
  const resolved = new URL(rawRef, baseUrl);
  if (resolved.origin !== PAGE_ORIGIN) {
    throw new Error(`Generated index.html references off-origin asset: ${rawRef}`);
  }
  const relativePath = decodeURIComponent(resolved.pathname).replace(/^\/+/, '');
  const fullPath = path.resolve(outDir, relativePath);
  if (!fullPath.startsWith(path.resolve(outDir) + path.sep) || !existsSync(fullPath)) {
    throw new Error(`Generated index.html references missing entry script: ${rawRef}`);
  }
  return fullPath;
}

function parseEmittedHtml(
  outDir: string,
  html: string,
): { bodyHtml: string; entryPath: string; preloadedFiles: string[] } {
  const doc = new DOMParser().parseFromString(html, 'text/html');
  const rootMount = doc.body?.querySelector('#root');
  if (!doc.body || !rootMount) {
    throw new Error('Generated index.html body is missing #root mount element');
  }
  // With JavaScript enabled, browsers parse <noscript> contents as text, so a
  // #root nested there (or inside an inert <template>) never exists at runtime.
  if (rootMount.closest('noscript, template')) {
    throw new Error('Generated index.html #root mount element is inside an inert <noscript> or <template>');
  }
  // CSP meta policies are left to Chromium, which loads the emitted page below;
  // a policy that blocks startup fails the browser mount assertion.
  // Browsers with JavaScript enabled never execute scripts inside <noscript>,
  // and <template> contents are inert, so only scripts outside both can boot the app.
  const script = Array.from(doc.querySelectorAll('script[type="module"][src]')).find(
    (el) => !el.closest('noscript, template'),
  );
  const src = script?.getAttribute('src')?.trim();
  if (!src) {
    throw new Error('Generated index.html is missing a browser-executed module script entry');
  }
  const baseHref = doc.querySelector('base[href]')?.getAttribute('href')?.trim();
  const baseUrl = baseHref ? new URL(baseHref, `${PAGE_ORIGIN}/`).toString() : `${PAGE_ORIGIN}/`;
  const entryPath = resolveSameOriginAsset(outDir, src, baseUrl);
  const integrity = script?.getAttribute('integrity')?.trim();
  if (integrity) {
    const [alg, expectedHash] = integrity.split('-', 2);
    const actualHash = createHash(alg).update(readFileSync(entryPath)).digest('base64');
    if (actualHash !== expectedHash) {
      throw new Error(`Generated index.html entry script failed integrity check: ${integrity}`);
    }
  }
  if (doc.querySelector('script[type="importmap" i]')) {
    throw new Error('Generated index.html contains an import map, which can redirect emitted module URLs');
  }
  // Anything the browser fetches on initial load: module scripts, modulepreload,
  // and ordinary <link rel=preload as=script> / prefetch hints, plus stylesheets.
  const eagerRefs = [
    ...Array.from(doc.querySelectorAll('script[src]')).filter((el) => !el.closest('noscript, template')),
    ...Array.from(doc.querySelectorAll('link[href]')).filter((el) => {
      const rel = (el.getAttribute('rel') ?? '').toLowerCase().split(/\s+/);
      return rel.some((r) => ['modulepreload', 'preload', 'prefetch', 'stylesheet'].includes(r));
    }),
  ]
    .map((el) => (el.getAttribute('src') ?? el.getAttribute('href'))?.trim())
    .filter((ref): ref is string => Boolean(ref));
  const preloadedFiles = eagerRefs
    .filter((ref) => {
      try {
        return new URL(ref, baseUrl).origin === PAGE_ORIGIN;
      } catch {
        return false;
      }
    })
    .map((ref) => path.basename(resolveSameOriginAsset(outDir, ref, baseUrl)));
  return { bodyHtml: doc.body.innerHTML.trim(), entryPath, preloadedFiles };
}

function extractStaticSpecifiers(filename: string, code: string): string[] {
  const source = ts.createSourceFile(filename, code, ts.ScriptTarget.Latest, false, ts.ScriptKind.JS);
  const specifiers: string[] = [];
  for (const stmt of source.statements) {
    if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
      specifiers.push(stmt.moduleSpecifier.text);
    } else if (ts.isExportDeclaration(stmt) && stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)) {
      specifiers.push(stmt.moduleSpecifier.text);
    }
  }
  return specifiers;
}

function extractAllSpecifiers(filename: string, code: string): string[] {
  const source = ts.createSourceFile(filename, code, ts.ScriptTarget.Latest, false, ts.ScriptKind.JS);
  const specifiers = extractStaticSpecifiers(filename, code);
  const visit = (node: ts.Node) => {
    if (
      ts.isCallExpression(node) &&
      node.expression.kind === ts.SyntaxKind.ImportKeyword &&
      node.arguments.length > 0 &&
      (ts.isStringLiteral(node.arguments[0]) || ts.isNoSubstitutionTemplateLiteral(node.arguments[0]))
    ) {
      specifiers.push(node.arguments[0].text);
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return specifiers;
}

function assertNoBareSpecifiers(filename: string, code: string): void {
  for (const specifier of extractAllSpecifiers(filename, code)) {
    if (!specifier.startsWith('./') && !specifier.startsWith('../')) {
      throw new Error(`Emitted chunk ${filename} contains bare import specifier: ${specifier}`);
    }
  }
}

function assertImportTargetsExist(assetsDir: string, filename: string, code: string): void {
  const importerDir = path.dirname(path.join(assetsDir, filename));
  const buildRoot = path.resolve(assetsDir, '..');
  for (const specifier of extractAllSpecifiers(filename, code)) {
    if (!specifier.startsWith('./') && !specifier.startsWith('../')) {
      throw new Error('Emitted chunk ' + filename + ' contains bare import specifier: ' + specifier);
    }
    const cleanSpecifier = decodeURIComponent(specifier.split(/[?#]/, 1)[0]);
    const target = path.resolve(importerDir, cleanSpecifier);
    const insideBuild = target.startsWith(buildRoot + path.sep);
    if (!insideBuild || !existsSync(target) || !statSync(target).isFile()) {
      throw new Error('Emitted chunk ' + filename + ' imports missing file: ' + specifier);
    }
  }
}

function collectStaticImportTargets(assetsDir: string, startFile: string): Set<string> {
  const visited = new Set<string>();
  const queue = [startFile];
  while (queue.length > 0) {
    const current = queue.shift()!;
    const fullPath = path.join(assetsDir, current);
    if (!existsSync(fullPath)) {
      continue;
    }
    const code = readFileSync(fullPath, 'utf8');
    for (const specifier of extractStaticSpecifiers(current, code)) {
      if (!specifier.startsWith('./') && !specifier.startsWith('../')) {
        continue;
      }
      const target = path.basename(path.resolve(assetsDir, specifier));
      if (!visited.has(target)) {
        visited.add(target);
        queue.push(target);
      }
    }
  }
  return visited;
}

const BROWSER_DRIVER = String.raw`

// usage: node driver.mjs <pageUrl>
// Drives the pinned Playwright Chromium. Every wait has a deadline, and the
// browser is closed in finally, on SIGTERM/SIGINT, and by an internal watchdog
// that fires before the parent test's subprocess timeout.
import { chromium } from 'playwright';

const [pageUrl, codemirrorInventory = ''] = process.argv.slice(2);
const codemirrorChunks = new Set(codemirrorInventory.split(',').filter(Boolean));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const out = { resultRendered: false, chatRendered: false, mounted: false, settingsOpened: false, compilerOpened: false, codemirrorBeforeCompiler: null, codemirrorAfterCompiler: null, pageErrors: [], error: null };
let browser;
let finished = false;
async function shutdown(code) {
  if (finished) return;
  finished = true;
  try { if (browser) await browser.close(); } catch {}
  process.stdout.write(JSON.stringify(out), () => process.exit(code));
}
const watchdog = setTimeout(() => { out.error = 'browser driver watchdog expired'; void shutdown(1); }, 50_000);
process.on('SIGTERM', () => { out.error = 'browser driver terminated'; void shutdown(1); });
process.on('SIGINT', () => { out.error = 'browser driver interrupted'; void shutdown(1); });

try {
  browser = await chromium.launch({ headless: true, timeout: 20_000 });
  const page = await browser.newPage();
  // Keep the smoke test independent of third-party hosts (Google Fonts).
  await page.route(/^https?:\/\/(?!127\.0\.0\.1[:/])/, (route) => route.abort());
  page.setDefaultTimeout(10_000);
  const urls = [];
  page.on('request', (req) => urls.push(req.url()));
  page.on('pageerror', (err) => out.pageErrors.push(String(err && err.message || err)));
  const waitFor = async (fn, ms = 10_000) => {
    try { await page.waitForFunction(fn, undefined, { timeout: ms }); return true; } catch { return false; }
  };
  const cmRequested = () => urls.some((u) => codemirrorChunks.has(new URL(u).pathname.split('/').pop()));
  await page.goto(pageUrl, { waitUntil: 'load', timeout: 15_000 });
  out.mounted = await waitFor(() => (document.getElementById('root')?.textContent ?? '').includes('sample.elf'));
  await page.evaluate(() => {
    Array.from(document.querySelectorAll('button')).find((b) => (b.getAttribute('aria-label') || '').includes('Settings'))?.click();
  });
  out.settingsOpened = await waitFor(() => document.querySelector('button[aria-label="Close settings"]') !== null, 6_000);
  await page.evaluate(() => { document.querySelector('button[aria-label="Close settings"]')?.click(); });
  await sleep(300);
  await page.evaluate(() => {
    Array.from(document.querySelectorAll('button, [role="button"]')).find((el) => (el.textContent ?? '').includes('sample.elf'))?.click();
  });
  await waitFor(() => Array.from(document.querySelectorAll('[role="tab"]')).some((el) => (el.textContent ?? '').includes('Compiler')), 6_000);
  out.resultRendered = await waitFor(() => (document.body.textContent ?? '').includes('result-viewer-smoke'), 8_000);
  await page.evaluate(() => {
    Array.from(document.querySelectorAll('[role="tab"]')).find((el) => (el.textContent ?? '').includes('Chat'))?.click();
  });
  out.chatRendered = await waitFor(() => Array.from(document.querySelectorAll('strong')).some((el) => (el.textContent ?? '').includes('markdown-verified')), 8_000);
  out.codemirrorBeforeCompiler = cmRequested();
  out.jsBeforeCompiler = urls.filter((u) => new URL(u).pathname.endsWith('.js')).map((u) => new URL(u).pathname.split('/').pop());
  await page.evaluate(() => {
    Array.from(document.querySelectorAll('[role="tab"]')).find((el) => (el.textContent ?? '').includes('Compiler'))?.click();
  });
  out.compilerOpened = await waitFor(() => document.querySelector('.cm-editor') !== null, 8_000);
  out.codemirrorAfterCompiler = cmRequested();
} catch (e) {
  out.error = String((e && e.stack) || e);
}
clearTimeout(watchdog);
await shutdown(0);
`;

async function runBrowserDriver(driverPath: string, pageUrl: string, inventory: string[], timeoutMs = 70_000): Promise<string> {
  // Own process group so a timeout can kill the driver and the Chromium it launched.
  const child = spawn(process.execPath, [driverPath, pageUrl, inventory.join(',')], {
    detached: true,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (chunk) => { stdout += String(chunk); });
  child.stderr.on('data', (chunk) => { stderr += String(chunk); });
  const killGroup = () => {
    if (child.pid) {
      try { process.kill(-child.pid, 'SIGKILL'); } catch { /* already exited */ }
    }
  };
  try {
    const code = await new Promise<number | null>((resolve, reject) => {
      const timer = setTimeout(() => {
        killGroup();
        reject(new Error('Browser driver timed out after ' + timeoutMs + 'ms'));
      }, timeoutMs);
      child.on('error', (err) => { clearTimeout(timer); reject(err); });
      child.on('exit', (exitCode) => { clearTimeout(timer); resolve(exitCode); });
    });
    if (code !== 0) {
      throw new Error('Browser driver exited with ' + code + ': ' + stderr.slice(0, 2000));
    }
    return stdout;
  } finally {
    killGroup();
  }
}

const CODEMIRROR_MODULE = /(^|[\/])(@codemirror|@lezer|@uiw)[\/]/;

function codemirrorModulesIn(assetsDir: string, chunkFile: string): string[] {
  const mapPath = path.join(assetsDir, chunkFile + '.map');
  if (!existsSync(mapPath)) {
    // Rolldown's generated runtime helper has no sources and therefore no sourcemap.
    if (chunkFile.startsWith('rolldown-runtime-')) return [];
    throw new Error('Missing sourcemap for emitted chunk ' + chunkFile);
  }
  const map = JSON.parse(readFileSync(mapPath, 'utf8')) as { sources?: string[] };
  return (map.sources ?? []).filter((source) => CODEMIRROR_MODULE.test(source.replace(/\\/g, '/')));
}

const chunkStem = (file: string): string => file.replace(/-[\w-]{8}\.(js|css)$/, '');

async function waitForCondition(predicate: () => boolean, timeoutMs = 4000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) {
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 40));
  }
}

describe('production bundle', () => {
  it('rejects missing #root, data-src, off-origin URLs, inert module scripts, or missing module script references in index.html', () => {
    const tmpDir = mkdtempSync(path.join(root, 'node_modules', '.r2b-html-check-'));
    try {
      expect(() => parseEmittedHtml(tmpDir, '<!doctype html><html><body><div>no root</div></body></html>')).toThrow(
        /missing #root mount element/i,
      );
      expect(() =>
        parseEmittedHtml(
          tmpDir,
          '<!doctype html><html><head><script type="module" data-src="/assets/index.js"></script></head><body><div id="root"></div></body></html>',
        ),
      ).toThrow(/missing a browser-executed module script entry/i);
      expect(() =>
        parseEmittedHtml(
          tmpDir,
          '<!doctype html><html><head><script type="module" src="//assets/index.js"></script></head><body><div id="root"></div></body></html>',
        ),
      ).toThrow(/off-origin asset/i);
      expect(() =>
        parseEmittedHtml(
          tmpDir,
          '<!doctype html><html><head><base href="https://example.invalid/"><script type="module" src="/assets/index.js"></script></head><body><div id="root"></div></body></html>',
        ),
      ).toThrow(/off-origin asset/i);
      expect(() =>
        parseEmittedHtml(
          tmpDir,
          '<!doctype html><html><head><script type="module" src="/assets/does-not-exist.js"></script></head><body><div id="root"></div></body></html>',
        ),
      ).toThrow(/missing entry script/i);
      writeFileSync(path.join(tmpDir, 'inert-entry.js'), 'export {};');
      expect(() =>
        parseEmittedHtml(
          tmpDir,
          '<!doctype html><html><body><noscript><div id="root"></div></noscript><script type="module" src="/inert-entry.js"></script></body></html>',
        ),
      ).toThrow(/#root mount element is inside an inert/i);
      // <template> contents live in an inert fragment, so #root there is not found at all.
      expect(() =>
        parseEmittedHtml(
          tmpDir,
          '<!doctype html><html><body><template><div id="root"></div></template><script type="module" src="/inert-entry.js"></script></body></html>',
        ),
      ).toThrow(/missing #root mount element/i);
      writeFileSync(path.join(tmpDir, 'inert-entry.js'), 'export {};');
      for (const wrapper of ['noscript', 'template']) {
        expect(() =>
          parseEmittedHtml(
            tmpDir,
            '<!doctype html><html><body><div id="root"></div><' + wrapper + '><script type="module" src="/inert-entry.js"></script></' + wrapper + '></body></html>',
          ),
        ).toThrow(/missing a browser-executed module script entry/i);
      }
      const assetsDir = path.join(tmpDir, 'assets');
      mkdirSync(assetsDir);
      writeFileSync(
        path.join(assetsDir, 'index-eager.js.map'),
        JSON.stringify({ version: 3, sources: ['../../node_modules/@codemirror/state/dist/index.js'], mappings: '' }),
      );
      writeFileSync(
        path.join(assetsDir, 'plain.js.map'),
        JSON.stringify({ version: 3, sources: ['../../src/App.tsx'], mappings: '' }),
      );
      expect(codemirrorModulesIn(assetsDir, 'index-eager.js')).toHaveLength(1);
      expect(codemirrorModulesIn(assetsDir, 'plain.js')).toEqual([]);
      writeFileSync(path.join(assetsDir, 'present.js'), 'export {};');
      expect(() =>
        assertImportTargetsExist(assetsDir, 'SettingsDrawer.js', 'const load = () => import(' + '`' + './missing.js' + '`' + ');'),
      ).toThrow(/imports missing file/i);
      expect(() =>
        assertImportTargetsExist(assetsDir, 'SettingsDrawer.js', 'import "./missing.js";'),
      ).toThrow(/imports missing file/i);
      expect(() =>
        assertImportTargetsExist(assetsDir, 'SettingsDrawer.js', 'export { x } from "../outside.js";'),
      ).toThrow(/imports missing file/i);
      expect(() =>
        assertImportTargetsExist(assetsDir, 'SettingsDrawer.js', 'import "./present.js"; const load = () => import(' + '`' + './present.js' + '`' + ');'),
      ).not.toThrow();
      expect(() => assertNoBareSpecifiers('index.js', 'import dayjs from "dayjs";')).toThrow(
        /bare import specifier/i,
      );
      expect(() => assertNoBareSpecifiers('lazy.js', 'export const load = () => import("dayjs");')).toThrow(
        /bare import specifier/i,
      );
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('keeps production React in react-vendor, isolates CodeMirror, and mounts shell + lazy views cleanly', async () => {
    const outDir = mkdtempSync(path.join(root, 'node_modules', '.r2b-prod-bundle-'));
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const fetchStub = vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      let payload: unknown = {};
      if (url.includes('/api/health')) {
        payload = {
          status: 'ok',
          model: 'test-model',
          ghidra_ready: false,
          available_models: ['test-model'],
          features: { show_compiler: true },
        };
      } else if (url.includes('/api/compilers')) {
        payload = { compilers: [], available: [] };
      } else if (url.includes('/api/chats/sess-1/analysis')) {
        payload = {
          session: {
            session_id: 'sess-1',
            title: 'sample.elf',
            binary_path: 'sample.elf',
            created_at: '2026-01-01T00:00:00Z',
            updated_at: '2026-01-01T00:00:00Z',
            message_count: 1,
          },
          analysis: {
            type: 'analysis_result',
            binary: 'sample.elf',
            plan: { quick: true, deep: false, run_angr: false, persist_trajectory: true },
            quick_scan: { sniff: { file: 'ELF 64-bit LSB executable, x86-64, result-viewer-smoke' } },
            deep_scan: {},
            notes: [],
            issues: [],
          },
        };
      } else if (url.includes('/api/chats/sess-1/activities')) {
        payload = { activities: [] };
      } else if (url.includes('/api/chats/sess-1')) {
        payload = {
          session: {
            session_id: 'sess-1',
            title: 'sample.elf',
            binary_path: 'sample.elf',
            created_at: '2026-01-01T00:00:00Z',
            updated_at: '2026-01-01T00:00:00Z',
            message_count: 1,
          },
          messages: [
            {
              message_id: 'msg-1',
              session_id: 'sess-1',
              role: 'assistant',
              content: 'Summary with **markdown-verified** finding in `main`.',
              attachments: [],
              created_at: '2026-01-01T00:00:01Z',
            },
          ],
        };
      } else if (url.includes('/api/chats')) {
        payload = [
          {
            session_id: 'sess-1',
            title: 'sample.elf',
            binary_path: 'sample.elf',
            created_at: '2026-01-01T00:00:00Z',
            updated_at: '2026-01-01T00:00:00Z',
            message_count: 1,
          },
        ];
      } else if (url.includes('/api/models')) {
        payload = { models: ['test-model'] };
      } else if (url.includes('/api/tools/status')) {
        payload = { tools: {} };
      }
      return new Response(JSON.stringify(payload), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });
    const prevFetch = globalThis.fetch;
    globalThis.fetch = fetchStub as unknown as typeof fetch;

    const uncaughtErrors: unknown[] = [];
    const onError = (event: ErrorEvent) => {
      uncaughtErrors.push(event.error ?? event.message);
    };
    window.addEventListener('error', onError);

    try {
      execFileSync(process.execPath, [viteBin, 'build', '--outDir', outDir, '--emptyOutDir'], {
        cwd: root,
        env: { ...process.env, NODE_ENV: 'production' },
        stdio: 'pipe',
        timeout: 25_000,
      });

      const indexHtml = readFileSync(path.join(outDir, 'index.html'), 'utf8');
      const { bodyHtml, entryPath, preloadedFiles } = parseEmittedHtml(outDir, indexHtml);
      const entryFile = path.basename(entryPath);

      const assetsDir = path.join(outDir, 'assets');
      const jsFiles = readdirSync(assetsDir).filter((file) => file.endsWith('.js'));
      const reactChunk = jsFiles.find((file) => file.startsWith('react-vendor-'));
      const muiChunk = jsFiles.find((file) => file.startsWith('mui-vendor-'));
      const markdownChunk = jsFiles.find((file) => file.startsWith('markdown-vendor-'));
      const codemirrorChunk = jsFiles.find((file) => file.startsWith('codemirror-vendor-'));

      expect(reactChunk).toBeDefined();
      expect(muiChunk).toBeDefined();
      expect(markdownChunk).toBeDefined();
      expect(codemirrorChunk).toBeDefined();

      for (const file of jsFiles) {
        assertImportTargetsExist(assetsDir, file, readFileSync(path.join(assetsDir, file), 'utf8'));
      }

      const reactCode = readFileSync(path.join(assetsDir, reactChunk!), 'utf8');
      const muiCode = readFileSync(path.join(assetsDir, muiChunk!), 'utf8');
      const markdownCode = readFileSync(path.join(assetsDir, markdownChunk!), 'utf8');
      const codemirrorCode = readFileSync(path.join(assetsDir, codemirrorChunk!), 'utf8');

      expect(reactCode).toContain('react.transitional.element');
      expect(reactCode).toContain('react.dev/errors/');
      expect(muiCode).not.toContain('react.transitional.element');
      expect(markdownCode).not.toContain('react.transitional.element');
      expect(codemirrorCode).toContain('cm-editor');

      const reactStaticDeps = collectStaticImportTargets(assetsDir, reactChunk!);
      expect(reactStaticDeps.has(muiChunk!)).toBe(false);
      expect(reactStaticDeps.has(markdownChunk!)).toBe(false);
      expect(reactStaticDeps.has(codemirrorChunk!)).toBe(false);

      const eagerFiles = new Set<string>([entryFile, ...preloadedFiles]);
      for (const file of [entryFile, ...preloadedFiles]) {
        for (const dep of collectStaticImportTargets(assetsDir, file)) {
          eagerFiles.add(dep);
        }
      }
      const codemirrorChunks = jsFiles.filter((file) => file.startsWith('codemirror-vendor-'));
      expect(codemirrorChunks.length).toBeGreaterThan(0);
      for (const eagerFile of eagerFiles) {
        expect(eagerFile.startsWith('codemirror-vendor-')).toBe(false);
        expect(readFileSync(path.join(assetsDir, eagerFile), 'utf8')).not.toContain('cm-editor');
      }
      // Module membership from Rolldown sourcemaps catches CodeMirror utilities
      // that lack the cm-editor marker but still land in an eager chunk.
      // The sourcemap build is separate so the browser smoke test loads the same
      // output (no sourcemaps) that `npm run build` and release packaging emit.
      const mapDir = mkdtempSync(path.join(root, 'node_modules', '.r2b-prod-bundle-maps-'));
      let codemirrorStems: Set<string>;
      try {
        execFileSync(process.execPath, [viteBin, 'build', '--outDir', mapDir, '--emptyOutDir', '--sourcemap'], {
          cwd: root,
          env: { ...process.env, NODE_ENV: 'production' },
          stdio: 'pipe',
          timeout: 25_000,
        });
        const mapAssets = path.join(mapDir, 'assets');
        const mapJs = readdirSync(mapAssets).filter((file) => file.endsWith('.js'));
        codemirrorStems = new Set(
          mapJs
            .filter((file) => file.startsWith('codemirror-vendor-') || codemirrorModulesIn(mapAssets, file).length > 0)
            .map(chunkStem),
        );
        const mapIndex = readFileSync(path.join(mapDir, 'index.html'), 'utf8');
        const mapParsed = parseEmittedHtml(mapDir, mapIndex);
        const mapEager = new Set<string>([path.basename(mapParsed.entryPath), ...mapParsed.preloadedFiles]);
        for (const file of [path.basename(mapParsed.entryPath), ...mapParsed.preloadedFiles]) {
          if (!file.endsWith('.js')) continue;
          for (const dep of collectStaticImportTargets(mapAssets, file)) mapEager.add(dep);
        }
        for (const eagerFile of mapEager) {
          if (!eagerFile.endsWith('.js')) continue;
          expect(codemirrorModulesIn(mapAssets, eagerFile), eagerFile).toEqual([]);
        }
        expect(
          mapJs.filter((file) => file.startsWith('codemirror-vendor-')).flatMap((file) => codemirrorModulesIn(mapAssets, file)).length,
        ).toBeGreaterThan(0);
        // The sourcemap build must emit the same chunk set as the normal build.
        expect(mapJs.map(chunkStem).sort()).toEqual(jsFiles.map(chunkStem).sort());
      } finally {
        rmSync(mapDir, { recursive: true, force: true });
      }

      document.body.innerHTML = bodyHtml;
      await import(/* @vite-ignore */ pathToFileURL(entryPath).href);

      await waitForCondition(() => (document.getElementById('root')?.textContent ?? '').includes('sample.elf'));
      const rootEl = document.getElementById('root');
      expect(rootEl?.textContent ?? '').toContain('r2brief');

      const helpBtn = Array.from(document.querySelectorAll('button')).find((btn) =>
        (btn.getAttribute('aria-label') || btn.textContent || '').includes('How this works'),
      );
      expect(helpBtn).toBeDefined();
      helpBtn!.click();
      await waitForCondition(() => (document.body.textContent ?? '').includes('Binary plus thesis'));
      expect(document.body.textContent ?? '').toContain('Binary plus thesis');

      const closeHelpBtn = document.querySelector<HTMLButtonElement>('button[aria-label="Close help"]');
      closeHelpBtn?.click();
      const sessionNode = Array.from(document.querySelectorAll('button, [role="button"]')).find((el) =>
        (el.textContent ?? '').includes('sample.elf'),
      ) as HTMLElement | undefined;
      expect(sessionNode).toBeDefined();
      sessionNode!.click();
      await waitForCondition(() => (document.body.textContent ?? '').includes('result-viewer-smoke'));
      expect(document.body.textContent ?? '').toContain('result-viewer-smoke');
      await waitForCondition(() =>
        Array.from(document.querySelectorAll('[role="tab"]')).some((el) => (el.textContent ?? '').includes('Chat')),
      );
      const chatTab = Array.from(document.querySelectorAll('[role="tab"]')).find((el) =>
        (el.textContent ?? '').includes('Chat'),
      ) as HTMLElement | undefined;
      expect(chatTab).toBeDefined();
      chatTab!.click();
      await waitForCondition(() => (document.body.textContent ?? '').includes('markdown-verified'));
      expect(document.body.innerHTML).toContain('<strong>markdown-verified</strong>');

      expect(document.head.innerHTML).not.toContain(codemirrorChunk!);

      const compilerTab = Array.from(document.querySelectorAll('[role="tab"]')).find((el) =>
        (el.textContent ?? '').includes('Compiler'),
      ) as HTMLElement | undefined;
      expect(compilerTab).toBeDefined();
      compilerTab!.click();
      await waitForCondition(() => document.querySelector('.cm-editor') !== null);
      expect(document.querySelector('.cm-editor')).not.toBeNull();

      const settingsBtn = Array.from(document.querySelectorAll('button')).find((btn) =>
        (btn.getAttribute('aria-label') || btn.textContent || '').includes('Settings'),
      );
      expect(settingsBtn).toBeDefined();
      settingsBtn!.click();
      await waitForCondition(() => document.querySelector('button[aria-label="Close settings"]') !== null);
      expect(document.querySelector('button[aria-label="Close settings"]')).not.toBeNull();
      expect(document.body.textContent ?? '').toContain('Appearance');

      // Load the emitted page itself in a real browser over HTTP so the browser's
      // own HTML parser and module loader decide whether the app boots.
      const mimeTypes: Record<string, string> = {
        '.html': 'text/html',
        '.js': 'text/javascript',
        '.css': 'text/css',
        '.svg': 'image/svg+xml',
      };
      const apiPayload = (url: string): { status: number; body: unknown } => {
        if (url.includes('/api/health')) {
          return {
            status: 200,
            body: {
              status: 'ok',
              model: 'test-model',
              ghidra_ready: false,
              available_models: ['test-model'],
              features: { show_compiler: true },
            },
          };
        }
        if (url.includes('/api/compilers')) return { status: 200, body: { compilers: [], available: [] } };
        if (url.includes('/api/chats/sess-1/analysis')) {
          return {
            status: 200,
            body: {
              session: {
                session_id: 'sess-1',
                title: 'sample.elf',
                binary_path: 'sample.elf',
                created_at: '2026-01-01T00:00:00Z',
                updated_at: '2026-01-01T00:00:00Z',
                message_count: 1,
              },
              analysis: {
                type: 'analysis_result',
                binary: 'sample.elf',
                plan: { quick: true, deep: false, run_angr: false, persist_trajectory: true },
                quick_scan: { sniff: { file: 'ELF 64-bit LSB executable, x86-64, result-viewer-smoke' } },
                deep_scan: {},
                notes: [],
                issues: [],
              },
            },
          };
        }
        if (url.includes('/api/chats/sess-1/activities')) return { status: 200, body: { activities: [] } };
        if (url.includes('/api/chats/sess-1')) {
          return {
            status: 200,
            body: {
              session: {
                session_id: 'sess-1',
                title: 'sample.elf',
                binary_path: 'sample.elf',
                created_at: '2026-01-01T00:00:00Z',
                updated_at: '2026-01-01T00:00:00Z',
                message_count: 1,
              },
              messages: [
                {
                  message_id: 'msg-1',
                  session_id: 'sess-1',
                  role: 'assistant',
                  content: 'Summary with **markdown-verified** finding in `main`.',
                  attachments: [],
                  created_at: '2026-01-01T00:00:01Z',
                },
              ],
            },
          };
        }
        if (url.includes('/api/chats')) {
          return {
            status: 200,
            body: [
              {
                session_id: 'sess-1',
                title: 'sample.elf',
                binary_path: 'sample.elf',
                created_at: '2026-01-01T00:00:00Z',
                updated_at: '2026-01-01T00:00:00Z',
                message_count: 1,
              },
            ],
          };
        }
        if (url.includes('/api/models')) return { status: 200, body: { models: ['test-model'] } };
        if (url.includes('/api/tools/status')) return { status: 200, body: { tools: {} } };
        return { status: 200, body: {} };
      };
      const server = createServer((req, res) => {
        const url = req.url ?? '/';
        if (url.startsWith('/api/')) {
          const { status, body } = apiPayload(url);
          res.writeHead(status, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(body));
          return;
        }
        const pathname = decodeURIComponent(url.split('?')[0]);
        const filePath = path.join(outDir, pathname === '/' ? 'index.html' : pathname);
        if (!filePath.startsWith(outDir + path.sep) || !existsSync(filePath) || !statSync(filePath).isFile()) {
          res.writeHead(404);
          res.end('not found');
          return;
        }
        res.writeHead(200, { 'Content-Type': mimeTypes[path.extname(filePath)] ?? 'application/octet-stream' });
        res.end(readFileSync(filePath));
      });
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
      const address = server.address();
      const port = typeof address === 'object' && address ? address.port : 0;
      let codemirrorInventory: string[] = [];
      let browserResult: {
        mounted: boolean;
        settingsOpened: boolean;
        resultRendered: boolean;
        chatRendered: boolean;
        jsBeforeCompiler: string[];
        compilerOpened: boolean;
        codemirrorBeforeCompiler: boolean | null;
        codemirrorAfterCompiler: boolean | null;
        pageErrors: string[];
        error: string | null;
      };
      try {
        codemirrorInventory = jsFiles.filter((file) => codemirrorStems.has(chunkStem(file)));
        expect(codemirrorInventory.length).toBeGreaterThan(0);
        const driverPath = path.join(outDir, '.browser-driver.mjs');
        writeFileSync(driverPath, BROWSER_DRIVER);
        // Async so this process can keep serving the emitted page while the browser loads it.
        const stdout = await runBrowserDriver(driverPath, 'http://127.0.0.1:' + port + '/', codemirrorInventory);
        browserResult = JSON.parse(stdout);
      } finally {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
      expect(browserResult.error).toBeNull();
      expect(browserResult.mounted).toBe(true);
      expect(browserResult.settingsOpened).toBe(true);
      expect(browserResult.resultRendered).toBe(true);
      expect(browserResult.chatRendered).toBe(true);
      expect(browserResult.codemirrorBeforeCompiler).toBe(false);
      expect(browserResult.jsBeforeCompiler.filter((file: string) => codemirrorInventory.includes(file))).toEqual([]);
      expect(browserResult.compilerOpened).toBe(true);
      expect(browserResult.codemirrorAfterCompiler).toBe(true);
      expect(browserResult.pageErrors).toEqual([]);

      expect(uncaughtErrors).toEqual([]);
      const reactRuntimeErrors = errorSpy.mock.calls
        .map((args) => args.map(String).join(' '))
        .filter((msg) => msg.includes('Minified React error') || msg.includes('Element type is invalid'));
      expect(reactRuntimeErrors).toEqual([]);
    } finally {
      window.removeEventListener('error', onError);
      globalThis.fetch = prevFetch;
      errorSpy.mockRestore();
      rmSync(outDir, { recursive: true, force: true });
    }
  }, 120_000);
});
