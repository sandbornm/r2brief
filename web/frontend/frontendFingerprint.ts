import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const FINGERPRINT_FILE = '.build-fingerprint.json';
export const WATCHED_FILES = [
  'index.html',
  'muiIconRewrite.ts',
  'package-lock.json',
  'package.json',
  'tsconfig.json',
  'vite.config.ts',
];
export const WATCHED_DIRS = ['public', 'src'];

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

export function computeFrontendFingerprint(frontendDir: string): string {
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

export function frontendBuildFingerprint(frontendDir: string) {
  let capturedFingerprint: string | null = null;
  return {
    name: 'frontend-build-fingerprint',
    apply: 'build' as const,
    buildStart() {
      capturedFingerprint = computeFrontendFingerprint(frontendDir);
    },
    generateBundle(this: { emitFile(asset: { type: 'asset'; fileName: string; source: string }): void }) {
      const fingerprint = capturedFingerprint ?? computeFrontendFingerprint(frontendDir);
      this.emitFile({
        type: 'asset',
        fileName: FINGERPRINT_FILE,
        source: JSON.stringify({ fingerprint }, null, 2) + '\n',
      });
    },
  };
}
