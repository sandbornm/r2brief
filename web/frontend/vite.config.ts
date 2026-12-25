import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';
import { frontendBuildFingerprint } from './frontendFingerprint.ts';
import { isAppSourceModule, rewriteMuiIconImports } from './muiIconRewrite.ts';

const muiIconHelper = fileURLToPath(new URL('./src/muiIconInterop.ts', import.meta.url));
const frontendRoot = path.dirname(fileURLToPath(import.meta.url));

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
  plugins: [react(), muiIconDefaultInterop(), frontendBuildFingerprint(frontendRoot)],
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
