import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { describe, expect, it, vi } from 'vitest';
import { computeFrontendFingerprint, frontendBuildFingerprint } from './frontendFingerprint';

const root = process.cwd();
const viteBin = path.join(root, 'node_modules', 'vite', 'bin', 'vite.js');

function extractBodyFromHtml(html: string): string {
  const match = html.match(/<body[^>]*>([\s\S]*?)<\/body>/i);
  if (!match) {
    throw new Error('Generated index.html is missing a <body> element');
  }
  const bodyHtml = match[1].trim();
  if (!/<[^>]+\bid=["']root["'][^>]*>/i.test(bodyHtml)) {
    throw new Error('Generated index.html body is missing #root mount element');
  }
  return bodyHtml;
}

function resolveEntryFromHtml(outDir: string, html: string): string {
  const match = html.match(/<script[^>]*\btype=["']module["'][^>]*\bsrc=["']([^"']+)["'][^>]*>/i)
    ?? html.match(/<script[^>]*\bsrc=["']([^"']+)["'][^>]*\btype=["']module["'][^>]*>/i);
  if (!match) {
    throw new Error('Generated index.html is missing a module script entry');
  }
  const relativeSrc = match[1].replace(/^\/+/, '');
  const entryPath = path.resolve(outDir, relativeSrc);
  if (!existsSync(entryPath)) {
    throw new Error(`Generated index.html references missing entry script: ${match[1]}`);
  }
  return entryPath;
}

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
  it('rejects broken or missing module script references in index.html', () => {
    const tmpDir = mkdtempSync(path.join(root, 'node_modules', '.r2b-html-check-'));
    try {
      expect(() => resolveEntryFromHtml(tmpDir, '<!doctype html><html><body></body></html>')).toThrow(
        /missing a module script entry/i,
      );
      expect(() =>
        resolveEntryFromHtml(
          tmpDir,
          '<!doctype html><html><head><script type="module" src="/assets/does-not-exist.js"></script></head></html>',
        ),
      ).toThrow(/missing entry script/i);
      expect(() => extractBodyFromHtml('<!doctype html><html><body><div>no root</div></body></html>')).toThrow(
        /missing #root mount element/i,
      );
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('withholds fingerprint on mid-build edits, follows symlinked inputs, and sorts paths by UTF-8 bytes', () => {
    const tmpDir = mkdtempSync(path.join(root, 'node_modules', '.r2b-fp-check-'));
    const externalDir = mkdtempSync(path.join(root, 'node_modules', '.r2b-fp-ext-'));
    try {
      mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
      mkdirSync(path.join(tmpDir, 'public'), { recursive: true });
      writeFileSync(path.join(tmpDir, 'package.json'), '{"name":"t"}');
      writeFileSync(path.join(tmpDir, 'tsconfig.json'), '{"compilerOptions":{}}');
      writeFileSync(path.join(tmpDir, 'src', 'App.tsx'), 'export const v = 1;');
      // Include U+E000 vs U+1F600 so UTF-8 byte order differs from UTF-16 code-unit order.
      writeFileSync(path.join(tmpDir, 'public', '\uE000.svg'), '<svg id="pua"/>');
      writeFileSync(path.join(tmpDir, 'public', '\u{1F600}.svg'), '<svg id="emoji"/>');

      const expectedBefore = computeFrontendFingerprint(tmpDir);
      // Shared contract digest verified identically by Python unit tests.
      expect(expectedBefore).toBe('b9f29b3ba26e8ba0978d57c48a0783b4db68e68f0ec913d51fc286869faf8127');

      // Clean build emits the fingerprint captured at config load.
      const cleanPlugin = frontendBuildFingerprint(tmpDir);
      const cleanEmitted: Array<{ fileName: string; source: string }> = [];
      cleanPlugin.generateBundle.call({ emitFile: (asset) => cleanEmitted.push(asset) });
      expect(cleanEmitted).toHaveLength(1);
      expect((JSON.parse(cleanEmitted[0].source) as { fingerprint: string }).fingerprint).toBe(expectedBefore);

      // Edit after config load (before or during build) withholds fingerprint emission.
      const dirtyPlugin = frontendBuildFingerprint(tmpDir);
      writeFileSync(path.join(tmpDir, 'vite.config.ts'), 'export default {};');
      const dirtyEmitted: Array<{ fileName: string; source: string }> = [];
      dirtyPlugin.generateBundle.call({ emitFile: (asset) => dirtyEmitted.push(asset) });
      expect(dirtyEmitted).toHaveLength(0);

      // Editing a symlink target outside watched paths changes the fingerprint.
      const extTarget = path.join(externalDir, 'shared.ts');
      writeFileSync(extTarget, 'export const shared = 1;');
      symlinkSync(extTarget, path.join(tmpDir, 'src', 'shared.ts'));
      const beforeTargetEdit = computeFrontendFingerprint(tmpDir);
      writeFileSync(extTarget, 'export const shared = 2;');
      expect(computeFrontendFingerprint(tmpDir)).not.toBe(beforeTargetEdit);

      // Editing frontendFingerprint.ts and tsconfig.json changes the fingerprint.
      writeFileSync(path.join(tmpDir, 'frontendFingerprint.ts'), 'export const fp = 1;');
      const withHelper = computeFrontendFingerprint(tmpDir);
      writeFileSync(path.join(tmpDir, 'frontendFingerprint.ts'), 'export const fp = 2;');
      expect(computeFrontendFingerprint(tmpDir)).not.toBe(withHelper);

      const beforeTsconfig = computeFrontendFingerprint(tmpDir);
      writeFileSync(path.join(tmpDir, 'tsconfig.json'), '{"compilerOptions":{"useDefineForClassFields":false}}');
      expect(computeFrontendFingerprint(tmpDir)).not.toBe(beforeTsconfig);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
      rmSync(externalDir, { recursive: true, force: true });
    }
  });

  it('keeps production React in react-vendor and mounts shell + lazy views without runtime errors', async () => {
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
      const bodyHtml = extractBodyFromHtml(indexHtml);
      const entryPath = resolveEntryFromHtml(outDir, indexHtml);
      const fpRaw = readFileSync(path.join(outDir, '.build-fingerprint.json'), 'utf8');
      expect((JSON.parse(fpRaw) as { fingerprint?: string }).fingerprint).toMatch(/^[0-9a-f]{64}$/);

      const assetsDir = path.join(outDir, 'assets');
      const jsFiles = readdirSync(assetsDir).filter((file) => file.endsWith('.js'));
      const reactChunk = jsFiles.find((file) => file.startsWith('react-vendor-'));
      const muiChunk = jsFiles.find((file) => file.startsWith('mui-vendor-'));
      const markdownChunk = jsFiles.find((file) => file.startsWith('markdown-vendor-'));

      expect(reactChunk).toBeDefined();
      expect(muiChunk).toBeDefined();
      expect(markdownChunk).toBeDefined();

      const reactCode = readFileSync(path.join(assetsDir, reactChunk!), 'utf8');
      const muiCode = readFileSync(path.join(assetsDir, muiChunk!), 'utf8');
      const markdownCode = readFileSync(path.join(assetsDir, markdownChunk!), 'utf8');

      expect(reactCode).toContain('react.transitional.element');
      expect(reactCode).toContain('react.dev/errors/');
      expect(reactCode).not.toMatch(/from["']\.\/(?:mui|markdown)-vendor-/);
      expect(muiCode).not.toContain('react.transitional.element');
      expect(markdownCode).not.toContain('react.transitional.element');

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

      const compilerTab = Array.from(document.querySelectorAll('[role="tab"]')).find((el) =>
        (el.textContent ?? '').includes('Compiler'),
      ) as HTMLElement | undefined;
      expect(compilerTab).toBeDefined();
      compilerTab!.click();
      await waitForCondition(() => document.querySelector('.cm-editor') !== null);
      expect(document.querySelector('.cm-editor')).not.toBeNull();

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
  }, 30_000);
});
