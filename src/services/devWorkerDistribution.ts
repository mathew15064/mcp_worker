import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import mcpConfig from '../config/mcpConfig';

const directory = path.resolve(__dirname, '../../dev-worker');
const files = [
  'worker_mcp-darwin-amd64', 'worker_mcp-darwin-arm64',
  'worker_mcp-linux-386', 'worker_mcp-linux-amd64', 'worker_mcp-linux-arm64',
  'worker_mcp-linux-armv7', 'worker_mcp-windows-amd64.exe', 'worker_mcp-windows-arm64.exe',
] as const;
const hex = /^[a-f0-9]{64}$/;
const commitPattern = /^[a-f0-9]{40}$/;
const digest = (bytes: Buffer) => crypto.createHash('sha256').update(bytes).digest('hex');

function readRegular(name: string, limit: number): Buffer {
  const dir = fs.lstatSync(directory);
  if (!dir.isDirectory() || dir.isSymbolicLink()) throw new Error('Invalid Dev bundle directory');
  const fd = fs.openSync(path.join(directory, name), fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size < 1 || stat.size > limit)
      throw new Error('Invalid Dev bundle file');
    const bytes = Buffer.alloc(stat.size);
    let offset = 0;
    while (offset < bytes.length) {
      const count = fs.readSync(fd, bytes, offset, bytes.length - offset, null);
      if (!count) throw new Error('Dev bundle file truncated');
      offset += count;
    }
    if (fs.readSync(fd, Buffer.alloc(1), 0, 1, null) !== 0 || fs.fstatSync(fd).size !== stat.size)
      throw new Error('Dev bundle file changed');
    return bytes;
  } finally { fs.closeSync(fd); }
}

function trustedOrigin(): string {
  try {
    const origin = new URL(mcpConfig.publicBaseUrl);
    return origin.protocol === 'https:' && !origin.username && !origin.password &&
      origin.pathname === '/' && !origin.search && !origin.hash ? origin.origin : '';
  } catch { return ''; }
}

function readManifest() {
  const commit = process.env.MCP_WORKER_GIT_SHA || '';
  if (!commitPattern.test(commit) || commit.length !== 40) throw new Error('Unidentified server build');
  const release = readRegular('WORKER_RELEASE', 256);
  const meta = /^version=((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))\ncommit=([a-f0-9]{40})\n$/.exec(release.toString('utf8'));
  if (!meta || meta[2] !== commit || release.toString('utf8') !== 'version='+meta[1]+'\ncommit='+commit+'\n')
    throw new Error('Mismatched Dev bundle identity');
  const sums = readRegular('SHA256SUMS', 4096);
  const names = [...files, 'WORKER_RELEASE'];
  const lines = sums.toString('ascii').split('\n');
  if (lines.length !== names.length+1 || lines.pop() !== '') throw new Error('Invalid manifest inventory');
  const hashes = new Map<string, string>();
  for (const [i,name] of names.entries()) {
    const value = lines[i].slice(0,64);
    if (!hex.test(value) || lines[i] !== value+'  '+name) throw new Error('Invalid manifest entry');
    hashes.set(name,value);
  }
  if (digest(release) !== hashes.get('WORKER_RELEASE')) throw new Error('Metadata digest mismatch');
  for (const file of files) {
    const stat = fs.lstatSync(path.join(directory, file));
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size < 1 || stat.size > 32*1024*1024)
      throw new Error('Missing or unsafe Dev artifact');
  }
  return { version: meta[1], commit, manifestSha256: digest(sums), artifacts: files.map(file => ({file, sha256: hashes.get(file)!})) };
}

// Explicit opt-in to a separate authenticated HTTPS development channel.
// This is NOT signed-release approval; public signed endpoints stay closed.
export function devWorkerStatus(secure: boolean) {
  if (process.env.MCP_WORKER_DEV_DISTRIBUTION !== '1') return { available: false as const, code: 'DISABLED' };
  if (!secure || !trustedOrigin()) return { available: false as const, code: 'HTTPS_REQUIRED' };
  try {
    const manifest = readManifest();
    return { available: true as const, code: 'DEV_UNSIGNED', ...manifest, origin: trustedOrigin() };
  } catch {
    return { available: false as const, code: 'BUNDLE_UNAVAILABLE' };
  }
}

export function readDevWorker(secure: boolean, commit: string, sha256: string, file: string) {
  const status = devWorkerStatus(secure);
  if (!status.available || status.commit !== commit || !hex.test(sha256))
    return null;
  const artifact = status.artifacts.find(a => a.file === file && a.sha256 === sha256);
  if (!artifact) return null;
  try {
    const bytes = readRegular(artifact.file, 32*1024*1024);
    if (digest(bytes) !== artifact.sha256) return null;
    return { bytes, file: artifact.file, sha256: artifact.sha256 };
  } catch { return null; }
}
