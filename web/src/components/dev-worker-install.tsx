import { useState } from 'react';
import { Copy, Download } from 'lucide-react';
import { toast } from 'sonner';
import { Button } from '@/components/ui/button';
import type { UiState } from '@/types';

const names: Record<string,string> = {
  'worker_mcp-linux-amd64': 'Linux x86-64',
  'worker_mcp-linux-arm64': 'Linux ARM64',
  'worker_mcp-linux-386': 'Linux x86',
  'worker_mcp-linux-armv7': 'Linux ARMv7',
  'worker_mcp-darwin-amd64': 'macOS Intel',
  'worker_mcp-darwin-arm64': 'macOS Apple Silicon',
  'worker_mcp-windows-amd64.exe': 'Windows x86-64',
  'worker_mcp-windows-arm64.exe': 'Windows ARM64',
};
export function DevWorkerInstall({ status, csrfToken, personal = false }: {
  status: UiState['data']['devWorker'];
  csrfToken: string;
  personal?: boolean;
}) {
  const [selected,setSelected] = useState('worker_mcp-linux-amd64');
  if (!status || !status.available) return (
    <section className="space-y-2 rounded-xl border p-4" data-dev-worker-install>
      <p className="text-sm font-semibold">Dev Distribution — unavailable</p>
      <p className="text-xs text-muted-foreground">{status?.code === 'PERSONAL_ENROLLMENT_DISABLED' ? 'Personal Worker enrollment is disabled by the administrator.' : 'The administrator must enable the separate HTTPS development channel with a matching bundled build. Signed distribution is unaffected.'}</p>
      {status && <p className="text-xs font-mono">{status.code}</p>}
    </section>
  );
  const artifact = status.artifacts.find(a => a.file === selected && Object.hasOwn(names,a.file));
  if (!artifact || !/^[a-f0-9]{40}$/.test(status.commit) || !/^[a-f0-9]{64}$/.test(artifact.sha256) || !csrfToken) return null;
  const file = artifact.file;
  const windows = file.endsWith('.exe');
  const mac = file.includes('-darwin-');
  const [major, minor] = status.version.split('.').map(Number);
  const linuxInstall = file.includes('-linux-') && (major > 2 || (major === 2 && minor >= 4));
  // The operator downloads the file into a private persistent directory first.
  // Never download/execute automatically or edit an existing installation.
  const command = windows
    ? [
        '$ErrorActionPreference = "Stop"',
        'if ((Test-Path (Join-Path $HOME ".worker_mcp")) -or (Test-Path (Join-Path $HOME ".mcp_worker"))) { throw "Existing Worker detected; do not use Dev install" }',
        'if ($env:MCP_WORKER_WORKER_HOME) { throw "Custom Worker home configured; inspect existing installation" }',
        'if ((Get-FileHash -Algorithm SHA256 -LiteralPath ".\\' + file + '").Hash.ToLowerInvariant() -cne "' + artifact.sha256 + '") { throw "Checksum mismatch" }',
        '& ".\\' + file + '" version',
      ].join('\n')
    : [
        '(',
        '  set -eu',
        '  test ! -e "$HOME/.worker_mcp" && test ! -L "$HOME/.worker_mcp" || { echo "Existing Worker detected; stop" >&2; exit 1; }',
        '  test ! -e "$HOME/.mcp_worker" && test ! -L "$HOME/.mcp_worker" || { echo "Existing Worker detected; stop" >&2; exit 1; }',
        '  test -z "${MCP_WORKER_WORKER_HOME:-}" || { echo "Custom Worker home configured; stop" >&2; exit 1; }',
        '  test -f ./' + file + ' && test ! -L ./' + file,
        "  printf '%s  %s\\n' '" + artifact.sha256 + "' '" + file + "' | " + (mac ? 'shasum -a 256 -c -' : 'sha256sum -c -'),
        '  chmod 700 ./' + file,
        '  ./' + file + ' version',
        ...(linuxInstall ? ['  ./' + file + ' install --sha256 ' + artifact.sha256] : []),
        ')',
      ].join('\n');
  const quoted = "'" + status.origin.replace(/'/g, "'\\''") + "'";
  const login = (linuxInstall ? '"$HOME/.local/bin/mcp_worker"' : (windows ? '.\\' : './') + file) + ' login --server ' + quoted;
  const copy = (value:string) => { void navigator.clipboard.writeText(value).then(()=>toast.success('Copied')).catch(()=>toast.error('Copy failed')); };
  return (
    <section className="min-w-0 space-y-3 rounded-xl border p-4" data-dev-worker-install>
      <p className="text-sm font-semibold">Dev Quick Install</p>
      <p className="text-xs text-muted-foreground">Unsigned development binary. Trust depends on this HTTPS Server and its administrator. SHA256 checks integrity, not independent authenticity. New trusted machines only; never use this to replace an enrolled signed Worker.</p>
      <p className="break-all text-xs font-mono">v{status.version} · {status.commit}</p>
      <label className="block text-sm font-medium" htmlFor="dev-worker-platform">1. Select platform and download</label>
      <select id="dev-worker-platform" className="w-full rounded-md border bg-background p-2 text-sm" value={selected} onChange={e=>setSelected(e.target.value)}>
        {status.artifacts.filter(a=>Object.hasOwn(names,a.file)).map(a=><option key={a.file} value={a.file}>{names[a.file]}</option>)}
      </select>
      <form method="post" action={(personal ? '/account' : '/admin')+'/dev-worker/'+status.commit+'/'+artifact.sha256+'/'+file}>
        <input type="hidden" name="_csrf" value={csrfToken} />
        <Button size="sm" type="submit"><Download className="size-4"/> Download Dev Worker</Button>
      </form>
      <p className="break-all text-xs font-mono">SHA256: {artifact.sha256}</p>
      <p className="text-sm font-medium">{linuxInstall ? '2. Verify and install mcp_worker' : '2. Verify SHA256 before running'}</p>
      <p className="text-xs text-muted-foreground">{linuxInstall ? 'Open a terminal in the private download folder. Verify and install as the intended OS user. For root-owned Linux systemd setup, append --systemd to the install command.' : 'Save the downloaded file in a private, permanent folder on the target machine. Open a terminal in that folder. Verify before running:'}</p>
      <pre className="overflow-auto rounded-md border bg-secondary/40 p-3 text-xs"><code>{command}</code></pre>
      <Button size="sm" variant="outline" onClick={()=>copy(command)}><Copy className="size-3.5"/> Copy verification</Button>
      <p className="text-sm font-medium">3. Enroll and log in</p>
      <p className="text-xs text-muted-foreground">Only after verification succeeds, generate a one-time enrollment token and run the login command below.</p>
      <pre className="overflow-auto rounded-md border bg-secondary/40 p-3 text-xs"><code>{login}</code></pre>
      <Button size="sm" variant="outline" onClick={()=>copy(login)}><Copy className="size-3.5"/> Copy Dev login</Button>
      {linuxInstall && <p className="text-xs text-muted-foreground">After installation, add ~/.local/bin to PATH if needed. Use mcp_worker start, stop, restart, status, logs or uninstall. For existing installations, use reviewed migration instead.</p>}
    </section>
  );
}
