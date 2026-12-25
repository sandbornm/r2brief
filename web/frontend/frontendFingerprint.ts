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
      if (fs.statSync(full).isFile()) {
        relPaths.push(name);
      }
    } catch {
      // ignore missing or broken links
    }
  }
  const seenDirs = new Set<string>();
  const walk = (dir: string) => {
    let realDir: string;
    try {
      realDir = fs.realpathSync(dir);
    } catch {
      return;
    }
    if (seenDirs.has(realDir)) {
      return;
    }
    seenDirs.add(realDir);
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      let stat: fs.Stats;
      try {
        stat = fs.statSync(full);
      } catch {
        continue;
      }
      if (stat.isDirectory()) {
        walk(full);
      } else if (stat.isFile()) {
        relPaths.push(path.relative(frontendDir, full).split(path.sep).join('/'));
      }
    }
  };
  for (const dirName of WATCHED_DIRS) {
    const dir = path.join(frontendDir, dirName);
    try {
      if (fs.statSync(dir).isDirectory()) {
        walk(dir);
      }
    } catch {
      // ignore missing dirs
    }
  }
  relPaths.sort((a, b) => Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8')));
  return relPaths;
}

export function computeFrontendFingerprint(frontendDir: string): string {
  const hash = crypto.createHash('sha256');
  for (const rel of collectFrontendInputPaths(frontendDir)) {
    const data = fs.readFileSync(path.join(frontendDir, rel));
    hash.update(rel, 'utf8');
    hash.update('\0');
    hash.update(String(data.byteLength));
    hash.update('\0');
    hash.update(data);
    hash.update('\0');
  }
  return hash.digest('hex');
}

export function frontendBuildFingerprint(frontendDir: string) {
  const configLoadFingerprint = computeFrontendFingerprint(frontendDir);
  return {
    name: 'frontend-build-fingerprint',
    apply: 'build' as const,
    generateBundle(this: { emitFile(asset: { type: 'asset'; fileName: string; source: string }): void }) {
      const currentFingerprint = computeFrontendFingerprint(frontendDir);
      if (currentFingerprint !== configLoadFingerprint) {
        return;
      }
      this.emitFile({
        type: 'asset',
        fileName: FINGERPRINT_FILE,
        source: JSON.stringify({ fingerprint: configLoadFingerprint }, null, 2) + '\n',
      });
    },
  };
}
