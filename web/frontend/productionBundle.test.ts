import { execFile, execFileSync } from 'node:child_process';
import { promisify } from 'node:util';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { homedir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import ts from 'typescript';
import { describe, expect, it, vi } from 'vitest';

const root = process.cwd();
const execFileAsync = promisify(execFile);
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
  const cspMeta = doc.querySelector('meta[http-equiv="content-security-policy" i]');
  if (cspMeta) {
    throw new Error(`Unexpected CSP meta tag in generated index.html: ${cspMeta.getAttribute('content') ?? ''}`);
  }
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

function findChromeBinary(): string {
  const candidates = [
    process.env.CHROME_BIN,
    '/usr/bin/google-chrome',
    '/usr/bin/google-chrome-stable',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Chromium.app/Contents/MacOS/Chromium',
  ].filter((c): c is string => Boolean(c));
  for (const cache of [path.join(homedir(), 'Library', 'Caches', 'ms-playwright'), path.join(homedir(), '.cache', 'ms-playwright')]) {
    if (!existsSync(cache)) continue;
    for (const dir of readdirSync(cache).filter((d) => d.startsWith('chromium')).sort().reverse()) {
      for (const sub of readdirSync(path.join(cache, dir))) {
        for (const bin of ['chrome-headless-shell', 'headless_shell', 'chrome']) {
          candidates.push(path.join(cache, dir, sub, bin));
        }
        candidates.push(path.join(cache, dir, sub, 'Chromium.app', 'Contents', 'MacOS', 'Chromium'));
      }
    }
  }
  const binary = candidates.find((c) => existsSync(c));
  if (!binary) {
    throw new Error('No Chrome/Chromium binary found for the production browser smoke test (set CHROME_BIN)');
  }
  return binary;
}

// Runs in a plain Node subprocess: jsdom's Event/WebSocket globals break CDP clients inside Vitest.
const BROWSER_DRIVER = String.raw`
// usage: node driver.mjs <binary> <pageUrl>
import { spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const [binary, pageUrl] = process.argv.slice(2);
const profileDir = mkdtempSync(path.join(tmpdir(), 'r2b-chrome-'));
const child = spawn(binary, ['--headless', '--disable-gpu', '--no-sandbox', '--no-first-run', '--remote-debugging-port=0', '--user-data-dir=' + profileDir, 'about:blank'], { stdio: 'ignore' });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const out = { mounted: false, settingsOpened: false, compilerOpened: false, codemirrorBeforeCompiler: null, codemirrorAfterCompiler: null, pageErrors: [], error: null };
try {
  const portFile = path.join(profileDir, 'DevToolsActivePort');
  const deadline = Date.now() + 15000;
  while (!existsSync(portFile) && Date.now() < deadline) await sleep(50);
  if (!existsSync(portFile)) throw new Error('no DevTools port');
  const port = readFileSync(portFile, 'utf8').split('\n')[0].trim();
  let target;
  while (!target?.webSocketDebuggerUrl && Date.now() < deadline) {
    const list = await (await fetch('http://127.0.0.1:' + port + '/json/list')).json();
    target = list.find((t) => t.type === 'page');
    if (!target) await sleep(50);
  }
  if (!target) throw new Error('no page target');
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => { ws.addEventListener('open', resolve); ws.addEventListener('error', () => reject(new Error('ws error'))); });
  let id = 0;
  const pending = new Map();
  const urls = [];
  ws.addEventListener('message', (ev) => {
    const msg = JSON.parse(String(ev.data));
    if (msg.method === 'Network.requestWillBeSent') urls.push(msg.params.request.url);
    if (msg.method === 'Runtime.exceptionThrown') out.pageErrors.push(msg.params.exceptionDetails?.exception?.description ?? msg.params.exceptionDetails?.text ?? 'exception');
    if (msg.id && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
  });
  const send = (method, params = {}) => new Promise((resolve) => { const i = ++id; pending.set(i, resolve); ws.send(JSON.stringify({ id: i, method, params })); });
  const evaluate = async (expression) => {
    const msg = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    return msg.result?.result?.value;
  };
  const waitFor = async (expression, ms = 10000) => {
    const end = Date.now() + ms;
    while (Date.now() < end) { if (await evaluate(expression)) return true; await sleep(100); }
    return false;
  };
  const cmRequested = () => urls.some((u) => path.basename(new URL(u).pathname).startsWith('codemirror-vendor-'));
  await send('Network.enable');
  await send('Page.enable');
  await send('Runtime.enable');
  await send('Page.navigate', { url: pageUrl });
  out.mounted = await waitFor("(document.getElementById('root')?.textContent ?? '').includes('sample.elf')");
  out.rootHtmlLength = await evaluate("(document.getElementById('root')?.innerHTML ?? '').length");
  await evaluate("Array.from(document.querySelectorAll('button')).find((b) => (b.getAttribute('aria-label') || '').includes('Settings'))?.click()");
  out.settingsOpened = await waitFor("document.querySelector('button[aria-label=\"Close settings\"]') !== null", 6000);
  await evaluate("document.querySelector('button[aria-label=\"Close settings\"]')?.click()");
  await sleep(300);
  await evaluate("Array.from(document.querySelectorAll('button, [role=\"button\"]')).find((el) => (el.textContent ?? '').includes('sample.elf'))?.click()");
  await waitFor("Array.from(document.querySelectorAll('[role=\"tab\"]')).some((el) => (el.textContent ?? '').includes('Compiler'))", 6000);
  out.codemirrorBeforeCompiler = cmRequested();
  await evaluate("Array.from(document.querySelectorAll('[role=\"tab\"]')).find((el) => (el.textContent ?? '').includes('Compiler'))?.click()");
  out.compilerOpened = await waitFor("document.querySelector('.cm-editor') !== null", 8000);
  out.codemirrorAfterCompiler = cmRequested();
  out.requested = urls;
  ws.close();
} catch (e) {
  out.error = String(e && e.stack || e);
} finally {
  child.kill('SIGKILL');
  await sleep(150);
  rmSync(profileDir, { recursive: true, force: true });
}
process.stdout.write(JSON.stringify(out));`;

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
          '<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="script-src \'none\'"><script type="module" src="/assets/index.js"></script></head><body><div id="root"></div></body></html>',
        ),
      ).toThrow(/unexpected csp meta tag/i);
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
        return new Response(JSON.stringify({ error: 'not found' }), {
          status: 404,
          headers: { 'Content-Type': 'application/json' },
        });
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
      expect(document.head.innerHTML).toContain(codemirrorChunk!);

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
        if (url.includes('/api/chats/sess-1/analysis')) return { status: 404, body: { error: 'not found' } };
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
      let browserResult: {
        mounted: boolean;
        settingsOpened: boolean;
        compilerOpened: boolean;
        codemirrorBeforeCompiler: boolean | null;
        codemirrorAfterCompiler: boolean | null;
        pageErrors: string[];
        error: string | null;
      };
      try {
        const driverPath = path.join(outDir, '.browser-driver.mjs');
        writeFileSync(driverPath, BROWSER_DRIVER);
        // Async so this process can keep serving the emitted page while the browser loads it.
        const { stdout } = await execFileAsync(
          process.execPath,
          [driverPath, findChromeBinary(), 'http://127.0.0.1:' + port + '/'],
          { encoding: 'utf8', timeout: 60_000 },
        );
        browserResult = JSON.parse(stdout);
      } finally {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
      expect(browserResult.error).toBeNull();
      expect(browserResult.mounted).toBe(true);
      expect(browserResult.settingsOpened).toBe(true);
      expect(browserResult.codemirrorBeforeCompiler).toBe(false);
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
