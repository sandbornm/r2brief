import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { build } from 'vite';
import { describe, expect, it, vi } from 'vitest';

const root = process.cwd();

describe('production bundle', () => {
  it('keeps React in react-vendor and mounts without React runtime errors', async () => {
    const outDir = mkdtempSync(path.join(root, 'node_modules', '.r2b-prod-bundle-'));
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const fetchStub = vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      let payload: unknown = {};
      if (url.includes('/api/health')) {
        payload = { status: 'ok', model: 'test-model', ghidra_ready: false, available_models: [] };
      } else if (url.includes('/api/chats')) {
        payload = [];
      } else if (url.includes('/api/models')) {
        payload = { models: [] };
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
      await build({
        configFile: path.join(root, 'vite.config.ts'),
        root,
        logLevel: 'silent',
        build: {
          outDir,
          emptyOutDir: true,
        },
      });

      const assetsDir = path.join(outDir, 'assets');
      const jsFiles = readdirSync(assetsDir).filter((file) => file.endsWith('.js'));
      const reactChunk = jsFiles.find((file) => file.startsWith('react-vendor-'));
      const muiChunk = jsFiles.find((file) => file.startsWith('mui-vendor-'));
      const markdownChunk = jsFiles.find((file) => file.startsWith('markdown-vendor-'));
      const entryChunk = jsFiles.find((file) => file.startsWith('index-'));

      expect(reactChunk).toBeDefined();
      expect(muiChunk).toBeDefined();
      expect(markdownChunk).toBeDefined();
      expect(entryChunk).toBeDefined();

      const reactCode = readFileSync(path.join(assetsDir, reactChunk!), 'utf8');
      const muiCode = readFileSync(path.join(assetsDir, muiChunk!), 'utf8');
      const markdownCode = readFileSync(path.join(assetsDir, markdownChunk!), 'utf8');

      expect(reactCode).toContain('react.transitional.element');
      expect(reactCode).not.toMatch(/from["']\.\/(?:mui|markdown)-vendor-/);
      expect(muiCode).not.toContain('react.transitional.element');
      expect(markdownCode).not.toContain('react.transitional.element');

      document.body.innerHTML = '<div id="root"></div>';
      await import(/* @vite-ignore */ pathToFileURL(path.join(assetsDir, entryChunk!)).href);

      for (let attempt = 0; attempt < 25; attempt += 1) {
        if ((document.getElementById('root')?.innerHTML.length ?? 0) > 100) {
          break;
        }
        await new Promise((resolve) => setTimeout(resolve, 40));
      }

      const rootEl = document.getElementById('root');
      expect(rootEl?.innerHTML.length ?? 0).toBeGreaterThan(100);
      expect(rootEl?.textContent ?? '').toContain('r2brief');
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
