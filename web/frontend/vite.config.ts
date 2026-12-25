import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';
import { isAppSourceModule, rewriteMuiIconImports } from './muiIconRewrite.ts';

const muiIconHelper = fileURLToPath(new URL('./src/muiIconInterop.ts', import.meta.url));
const FRONTEND_ROOT = path.dirname(fileURLToPath(import.meta.url));
const FINGERPRINT_FILE = '.build-fingerprint.json';
const WATCHED_FILES = [
  'index.html',
  'muiIconRewrite.ts',
  'package-lock.json',
  'package.json',
  'vite.config.ts',
];
const WATCHED_DIRS = ['public', 'src'];

function collectFrontendInputPaths(frontendDir: string): string[] {
  const relPaths: string[] = [];
  for (const name of WATCHED_FILES) {
    const full = path.join(frontendDir, name);
    if (fs.existsSync(full) && fs.statSync(full).isFile()) {
      relPaths.push(name);
    }
  }
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        relPaths.push(path.relative(frontendDir, full).split(path.sep).join('/'));
      }
    }
  };
  for (const dirName of WATCHED_DIRS) {
    const dir = path.join(frontendDir, dirName);
    if (fs.existsSync(dir) && fs.statSync(dir).isDirectory()) {
      walk(dir);
    }
  }
  relPaths.sort();
  return relPaths;
}

function computeFrontendFingerprint(frontendDir: string): string {
  const hash = crypto.createHash('sha256');
  for (const rel of collectFrontendInputPaths(frontendDir)) {
    const data = fs.readFileSync(path.join(frontendDir, rel));
    hash.update(rel);
    hash.update('\0');
    hash.update(String(data.byteLength));
    hash.update('\0');
    hash.update(data);
    hash.update('\0');
  }
  return hash.digest('hex');
}

function frontendBuildFingerprint() {
  let outDir = path.join(FRONTEND_ROOT, 'dist');
  return {
    name: 'frontend-build-fingerprint',
    apply: 'build' as const,
    configResolved(resolved: { root: string; build: { outDir: string } }) {
      outDir = path.resolve(resolved.root, resolved.build.outDir);
    },
    closeBundle() {
      const fingerprint = computeFrontendFingerprint(FRONTEND_ROOT);
      fs.mkdirSync(outDir, { recursive: true });
      fs.writeFileSync(
        path.join(outDir, FINGERPRINT_FILE),
        JSON.stringify({ fingerprint }, null, 2) + '\n',
        'utf8',
      );
    },
  };
}

// The dev prebundle serves @mui/icons-material defaults as { default: Icon }.
// needsInterop does not unwrap that default when the importer is ESM.
function muiIconDefaultInterop() {
  return {
    name: 'mui-icon-default-interop',
    enforce: 'pre' as const,
    transform(code: string, id: string) {
      if (!isAppSourceModule(id) || !code.includes('@mui/icons-material')) {
        return null;
      }
      const filename = id.split('?', 1)[0];
      let helperSpecifier = path.relative(path.dirname(filename), muiIconHelper).replace(/\\/g, '/').replace(/\.ts$/, '');
      if (!helperSpecifier.startsWith('.')) {
        helperSpecifier = `./${helperSpecifier}`;
      }
      const next = rewriteMuiIconImports(code, helperSpecifier);
      if (next === code) {
        return null;
      }
      return { code: next, map: null };
    },
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, '.', 'VITE_');
  const apiTarget = env.VITE_R2B_API_BASE || 'http://127.0.0.1:5050';

  return {
  plugins: [react(), muiIconDefaultInterop(), frontendBuildFingerprint()],
  server: {
    port: 5173,
    host: '127.0.0.1',
    // Tailscale Serve / MagicDNS hits Vite with the public hostname.
    allowedHosts: [
      'kali-raspberry-pi5.tailcba5f3.ts.net',
      '.ts.net',
    ],
    proxy: {
      '/api': {
        target: apiTarget,
        changeOrigin: true,
      },
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            {
              name: 'react-vendor',
              priority: 40,
              test: /[\\/]node_modules[\\/](react|react-dom|scheduler|react-is)[\\/]/,
            },
            {
              name: 'mui-vendor',
              priority: 30,
              test: /[\\/]node_modules[\\/](@mui|@emotion)[\\/]/,
            },
            {
              name: 'codemirror-vendor',
              priority: 20,
              test: /[\\/]node_modules[\\/](@codemirror|@lezer)[\\/]/,
            },
            {
              name: 'markdown-vendor',
              priority: 10,
              test: /[\\/]node_modules[\\/](react-markdown|remark-gfm)[\\/]/,
            },
          ],
        },
      },
    },
  },
  test: {
    globals: true,
    environment: 'jsdom',
    setupFiles: './src/test/setup.ts',
    coverage: {
      reporter: ['text', 'lcov'],
    },
  },
  };
});
