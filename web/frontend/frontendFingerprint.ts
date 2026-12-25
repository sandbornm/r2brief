import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const FINGERPRINT_FILE = '.build-fingerprint.json';
export const WATCHED_FILES = [
  'frontendFingerprint.ts',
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
    try {
      if (fs.lstatSync(full).isFile()) {
        relPaths.push(name);
      }
    } catch {
      // ignore missing files
    }
  }
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.isSymbolicLink()) {
        continue;
      }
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
    try {
      if (fs.lstatSync(dir).isDirectory()) {
        walk(dir);
      }
    } catch {
      // ignore missing dirs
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
