import { ChevronDown, Copy, Terminal } from 'lucide-react';
import { toast } from 'sonner';
import { Button } from '@/components/ui/button';
import type { UiState } from '@/types';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';

type WorkerOS = 'linux' | 'macos' | 'windows';

interface CommandStep {
  title: string;
  description: string;
  command: string;
}

function serverBaseUrl(mcpEndpoint: string) {
  try {
    const url = new URL(mcpEndpoint);
    if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password || url.search || url.hash || !url.pathname.endsWith('/mcp'))
      return '';
    return url.origin + url.pathname.slice(0, -4).replace(/\/$/, '');
  } catch {
    return '';
  }
}

function installerOrigin(serverUrl: string) {
  try {
    const url = new URL(serverUrl);
    return url.protocol === 'https:' && !url.username && !url.password &&
      url.pathname === '/' && !url.search && !url.hash &&
      /^https:\/\/[a-zA-Z0-9.-]+(?::[0-9]{1,5})?$/.test(url.origin) ? url.origin : '';
  } catch {
    return '';
  }
}

function installerName(os: WorkerOS) {
  return os === 'linux' ? 'install-linux.sh' : os === 'macos' ? 'install-macos.sh' : 'install-windows.ps1';
}

function loginCommand(os: WorkerOS, serverUrl: string, command = 'mcp_worker') {
  // Quote the server-configured URL for the target OS. Never include the enrollment token.
  const quotedUrl = os === 'windows'
    ? "'" + serverUrl.replace(/'/g, "''") + "'"
    : "'" + serverUrl.replace(/'/g, "'\\''") + "'";
  return command + ' login --server ' + quotedUrl;
}

function shellProfile(os: WorkerOS) {
  return os === 'macos'
    ? 'case "${SHELL##*/}" in zsh) rc_file="$HOME/.zshrc" ;; *) rc_file="$HOME/.bashrc" ;; esac'
    : 'rc_file="$HOME/.bashrc"';
}

function shellPathCommand(os: WorkerOS) {
  return [
    'case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) export PATH="$HOME/.local/bin:$PATH" ;; esac',
    shellProfile(os),
    'path_line=\'export PATH="$HOME/.local/bin:$PATH"\'',
    'if [ -L "$rc_file" ]; then',
    '  printf "Refusing to edit a symlinked shell profile: %s\\n" "$rc_file" >&2; false',
    'elif ! grep -Fqx "$path_line" "$rc_file" 2>/dev/null; then',
    '  printf \'\\n%s\\n\' "$path_line" >> "$rc_file"',
    'fi',
    'hash -r',
  ].join('\n');
}

function quickInstallCommand(os: WorkerOS, origin: string) {
  const download = origin + '/worker';
  if (os === 'windows') {
    return [
      "$ErrorActionPreference = 'Stop'",
      "$workerTmp = Join-Path ([IO.Path]::GetTempPath()) ('mcp-worker-install-' + [guid]::NewGuid().ToString('N'))",
      'New-Item -ItemType Directory -Path $workerTmp | Out-Null',
      'try {',
      "  $installer = Join-Path $workerTmp 'install-windows.ps1'",
      "  Invoke-WebRequest -MaximumRedirection 0 -Uri '" + download + "/install-windows.ps1' -OutFile $installer",
      "  if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) { throw 'Installer download failed' }",
      '  & $installer',
      "} finally { Remove-Item -LiteralPath $workerTmp -Recurse -Force -ErrorAction SilentlyContinue }",
      "$workerBin = Join-Path $env:LOCALAPPDATA 'BotReportWorker\\current'",
      "$userPath = [string][Environment]::GetEnvironmentVariable('Path', 'User')",
      "if (-not (@($userPath -split ';') | Where-Object { $_ -ieq $workerBin })) {",
      "  [Environment]::SetEnvironmentVariable('Path', (($userPath.TrimEnd(';') + ';' + $workerBin).TrimStart(';')), 'User')",
      '}',
      `if (-not (@($env:Path -split ';') | Where-Object { $_ -ieq $workerBin })) { $env:Path = "$workerBin;$env:Path" }`,
      "& (Join-Path $workerBin 'worker_mcp.exe') version",
    ].join('\n');
  }

  const script = os === 'macos' ? 'install-macos.sh' : 'install-linux.sh';
  return [
    'worker_tmp="$(mktemp -d /tmp/mcp-worker-install.XXXXXX)" && (',
    '  trap \'rm -rf -- "$worker_tmp"\' EXIT',
    '  cd "$worker_tmp" &&',
    "  curl --max-redirs 0 --proto '=https' --proto-redir '=https' -fsSLo " + script + ' ' + download + '/' + script + ' &&',
    '  test -s ' + script + ' &&',
    os === 'linux' ? '  MCP_WORKER_WORKER_SYSTEMD=1 sh ' + script : '  sh ' + script,
    ') && {',
    ...shellPathCommand(os).split('\n').map((line) => '  ' + line)
      .map((line) => line === '  fi' ? '  fi &&' : line === '  hash -r' ? '  hash -r &&' : line),
    '  worker_mcp version',
    '}',
  ].join('\n');
}

function installSteps(os: WorkerOS, serverUrl: string, origin: string): CommandStep[] {
  const download = origin + '/worker';
  const script = os === 'linux' ? 'install-linux.sh'
    : os === 'macos' ? 'install-macos.sh' : 'install-windows.ps1';
  const windows = os === 'windows';
  const temp = windows ? '$workerTmp' : '$worker_tmp';
  const downloadCommand = windows
    ? "$workerTmp = Join-Path ([IO.Path]::GetTempPath()) ('mcp-worker-install-' + [guid]::NewGuid().ToString('N'))\nNew-Item -ItemType Directory -Path $workerTmp | Out-Null\nInvoke-WebRequest -MaximumRedirection 0 -Uri '" + download + '/' + script + "' -OutFile (Join-Path $workerTmp '" + script + "')"
    : 'worker_tmp="$(mktemp -d /tmp/mcp-worker-install.XXXXXX)" && curl --max-redirs 0 --proto \'=https\' --proto-redir \'=https\' -fsSLo "$worker_tmp/' + script + '" ' + download + '/' + script;
  return [
    {
      title: 'Download the installer',
      description: 'Download the signed installer from this MCP server to an isolated temporary directory.',
      command: downloadCommand,
    },
    {
      title: 'Review the script',
      description: 'Inspect the downloaded installer before running it on your machine.',
      command: windows ? "Get-Content (Join-Path " + temp + " '" + script + "')"
        : 'cat "$worker_tmp/' + script + '"',
    },
    {
      title: 'Install the Worker',
      description: os === 'linux'
        ? 'Install the verified Linux Worker as a systemd service (requires root or passwordless sudo); clean temporary files afterward.'
        : 'Run the reviewed installer and remove the temporary script afterward.',
      command: windows
        ? "& (Join-Path $workerTmp '" + script + "')\nRemove-Item -LiteralPath $workerTmp -Recurse -Force"
        : (os === 'linux' ? 'MCP_WORKER_WORKER_SYSTEMD=1 sh ' : 'sh ') + '"$worker_tmp/' + script + '" && rm -rf -- "$worker_tmp"',
    },
    {
      title: 'Make the CLI available',
      description: windows
        ? 'Refresh the current PowerShell PATH. The installer also configures your user PATH.'
        : 'Export PATH now and save it once to your shell profile for future sessions.',
      command: windows
        ? "$env:Path = (Join-Path $env:LOCALAPPDATA 'BotReportWorker\\current') + ';' + $env:Path"
        : shellPathCommand(os),
    },
    {
      title: 'Log in and enroll',
      description: 'Paste your one-time token at the hidden prompt. Never put the token in a command.',
      command: loginCommand(os, serverUrl, 'worker_mcp'),
    },
    {
      title: 'Check connection',
      description: 'Check local status, then confirm the Worker is Online in this dashboard.',
      command: os === 'linux' ? 'worker_mcp status && systemctl status worker_mcp.service --no-pager' : 'worker_mcp status',
    },
  ];
}

function CommandCopy({
  command,
  label = 'Copy command',
}: {
  command: string;
  label?: string;
}) {
  return (
    <div className="flex min-w-0 flex-col gap-2 sm:flex-row sm:items-start">
      <pre className="max-h-64 min-w-0 max-w-full flex-1 overflow-auto whitespace-pre-wrap break-all md:whitespace-pre md:break-normal rounded-lg border border-border bg-secondary/40 px-3 py-2.5 font-mono text-xs leading-relaxed">
        <code>{command}</code>
      </pre>
      <Button
        type="button"
        size="sm"
        variant="outline"
        className="w-full sm:w-auto sm:self-start"
        aria-label={label}
        onClick={() => {
          void navigator.clipboard.writeText(command)
            .then(() => toast.success('Command copied'))
            .catch(() => toast.error('Copy failed'));
        }}
      >
        <Copy className="size-3.5" />
        Copy
      </Button>
    </div>
  );
}

function OperatingSystemTabs({
  mcpEndpoint,
  loginOnly = false,
  distributionApproved = false,
}: {
  mcpEndpoint: string;
  loginOnly?: boolean;
  distributionApproved?: boolean;
}) {
  const serverUrl = serverBaseUrl(mcpEndpoint);
  const origin = installerOrigin(serverUrl);
  const canInstall = distributionApproved === true && Boolean(origin);
  if (!serverUrl)
    return <p role="status" className="text-xs text-destructive">MCP server URL is unavailable.</p>;

  return (
    <Tabs defaultValue="linux" className="min-w-0">
      <TabsList aria-label="Worker operating system">
        <TabsTrigger value="linux">Linux</TabsTrigger>
        <TabsTrigger value="macos">macOS</TabsTrigger>
        <TabsTrigger value="windows">Windows</TabsTrigger>
      </TabsList>
      {(['linux', 'macos', 'windows'] as const).map((os) => (
        <TabsContent key={os} value={os} className="min-w-0 pt-3">
          {loginOnly ? (
            <div className="min-w-0 space-y-2" data-worker-login-command>
              <p className="text-xs text-muted-foreground">
                Run on a trusted machine with the Worker installed. The local hostname is the default name.
                Paste the one-time token at the hidden prompt. If already enrolled, check status instead.
                If your installed executable is named worker_mcp, use that name instead of mcp_worker.
              </p>
              <CommandCopy command={loginCommand(os, serverUrl)} />
            </div>
          ) : (
            <div className="min-w-0 space-y-4">
              <div className="min-w-0 space-y-3 rounded-xl border border-border/70 p-3 sm:p-4" data-worker-connect>
                <p className="text-sm font-semibold">Connect Worker</p>
                <p className="text-xs leading-relaxed text-muted-foreground">
                  Already installed? No reinstall or new release is needed. Get a one-time token for a new
                  enrollment and enter it at the hidden prompt. The local hostname is the default Worker name;
                  authentication and the immutable Worker ID remain separate. Already enrolled? Check status instead.
                  If your installed executable is named worker_mcp, use that name instead of mcp_worker.
                </p>
                <p className="text-xs font-medium">Log in and enroll</p>
                <CommandCopy command={loginCommand(os, serverUrl)} />
                <p className="text-xs font-medium">Check connection</p>
                <CommandCopy command="mcp_worker status" />
              </div>
              <details className="min-w-0 space-y-4 rounded-xl border border-border/70 p-3 sm:p-4" data-worker-optional-install>
                <summary className="cursor-pointer text-sm font-medium">New machine only — install from this server</summary>
                {!canInstall ? (
                  <section className="space-y-2 rounded-xl border border-border/80 bg-secondary/15 p-3 sm:p-4" data-worker-quick-install>
                    <p className="text-sm font-semibold">Quick Install — unavailable</p>
                    <p className="text-xs text-muted-foreground" role="status">
                      {origin ? 'Waiting for a signed, approved Worker package. No installer is currently available.' : 'A trusted HTTPS server origin is required for installation.'}
                      {' '}Existing Workers can log in without reinstalling.
                    </p>
                    {origin && <p className="break-all font-mono text-xs text-muted-foreground" data-worker-installer-endpoint>{origin + '/worker/' + installerName(os)}</p>}
                    <Button size="sm" variant="outline" disabled aria-label="Copy Quick Install">Copy</Button>
                  </section>
                ) : (<>
                <p className="text-xs text-muted-foreground">
                  {os === 'windows'
                    ? 'PowerShell · OpenSSL required'
                    : 'Terminal · curl and OpenSSL required'}
                </p>
                <section className="min-w-0 space-y-3 rounded-xl border border-border/80 bg-secondary/15 p-3 sm:p-4" data-worker-quick-install>
                  <div className="flex items-center gap-2">
                    <Terminal className="size-4 shrink-0 text-muted-foreground" />
                    <p className="text-sm font-semibold">Quick Install — one copy</p>
                  </div>
                  <p className="text-xs leading-relaxed text-muted-foreground">
                    {os === 'windows'
                      ? 'Download and execute the reviewed installer in a temporary PowerShell directory, then refresh PATH.'
                      : os === 'linux'
                        ? 'Install the signed-release Linux Worker as a boot-enabled systemd service (root or passwordless sudo required). Download in /tmp, clean up and persist PATH. Do not install on an untrusted VPS.'
                        : 'Download and run the signed-release installer in /tmp, clean temporary files, and configure PATH for this shell and future sessions.'}
                    {' '}Your Worker binary and identity stay in persistent user directories, never in /tmp.
                  </p>
                  <CommandCopy command={quickInstallCommand(os, origin)} label="Copy Quick Install" />
                </section>
                <details className="min-w-0 rounded-xl border border-border/70" data-worker-advanced>
                  <summary className="flex cursor-pointer list-none items-center justify-between gap-2 px-3 py-3 text-sm font-medium sm:px-4">
                    Advanced — download, review and install step by step
                    <ChevronDown className="size-4 shrink-0 text-muted-foreground" />
                  </summary>
                  <ol className="space-y-3 border-t border-border/70 p-3 sm:p-4" data-worker-install-steps>
                    {installSteps(os, serverUrl, origin).map((step, index) => (
                      <li key={step.title} className="min-w-0 rounded-lg border border-border/70 p-3 sm:p-4">
                        <div className="mb-3 flex items-start gap-2.5">
                          <span className="flex size-6 shrink-0 items-center justify-center rounded-full bg-secondary text-xs font-semibold">
                            {index + 1}
                          </span>
                          <div className="min-w-0 space-y-1">
                            <p className="text-sm font-semibold">{step.title}</p>
                            <p className="text-xs leading-relaxed text-muted-foreground">{step.description}</p>
                          </div>
                        </div>
                        <CommandCopy command={step.command} />
                      </li>
                    ))}
                  </ol>
                </details>
                </>)}
              </details>
            </div>
          )}
        </TabsContent>
      ))}
    </Tabs>
  );
}

export function WorkerInstallGuide({ mcpEndpoint, distributionApproved = false, personalDistribution }: {
  mcpEndpoint: string;
  distributionApproved?: boolean;
  personalDistribution?: UiState['data']['personalDistribution'];
}) {
  const origin = installerOrigin(serverBaseUrl(mcpEndpoint));
  const personalAvailable = personalDistribution?.available === true && Boolean(origin) && personalDistribution.origin === origin;
  const personalCommand = (mode: 'systemd' | 'manual' | 'install', platform = 'linux') => [
    'worker_tmp="$(mktemp -d /tmp/mcp-personal.XXXXXXXX)" && (',
    `  trap 'rm -f -- "$worker_tmp/install.sh"; rmdir -- "$worker_tmp"' EXIT`,
    `  status=$(curl -q --proto '=https' --max-redirs 0 --connect-timeout 10 --max-time 30 --max-filesize 65536 -fsS -o "$worker_tmp/install.sh" -w '%{http_code}' ` + origin + '/worker/personal/install-' + platform + '.sh) &&',
    '  test "$status" = 200 && sh "$worker_tmp/install.sh" --' + mode,
    ')',
  ].join('\n');
  const windowsPersonalCommand = [
    "$workerTmp = Join-Path $env:USERPROFILE ('.mcp-personal-script-' + [Guid]::NewGuid().ToString('N'))",
    "New-Item -ItemType Directory -Path $workerTmp -ErrorAction Stop | Out-Null",
    "try {",
    "  $script = Join-Path $workerTmp 'install.ps1'",
    "  $status = & curl.exe -q --proto '=https' --max-redirs 0 --connect-timeout 10 --max-time 30 --max-filesize 65536 -fsS -o $script -w '%{http_code}' " + origin + "/worker/personal/install-windows.ps1",
    "  if ($LASTEXITCODE -ne 0 -or $status -ne '200') { throw 'Installer download failed.' }",
    "  & $script",
    "} finally {",
    "  if (Test-Path -LiteralPath $script) { Remove-Item -LiteralPath $script }",
    "  Remove-Item -LiteralPath $workerTmp",
    "}",
  ].join('\n');
  return (
    <div className="min-w-0 space-y-4" data-worker-install-guide>
      {personalAvailable && (
        <section className="min-w-0 space-y-3 rounded-xl border border-border/70 p-3 sm:p-4" data-personal-linux-install>
          <p className="text-sm font-semibold">Personal Linux Quick Install</p>
          <p className="text-xs text-muted-foreground">Version {personalDistribution.version}. Trust this HTTPS server; SHA-256 checks integrity, not independent release authenticity. New machines only. Generate a one-time enrollment token first, then paste it at the hidden terminal prompt.</p>
          <p className="text-xs font-medium">Systemd (explicit root login, HOME=/root)</p>
          <p className="text-xs text-muted-foreground">The Worker runs with the root OS account's permissions. Use only on your own trusted machine.</p>
          <CommandCopy command={personalCommand('systemd')} label="Copy personal Linux systemd install" />
          <p className="text-xs font-medium">Manual (current OS user, no boot service)</p>
          <CommandCopy command={personalCommand('manual')} label="Copy personal Linux manual install" />
          <p className="text-xs font-medium">Owner-initiated Linux personal update</p>
          <p className="text-xs text-muted-foreground">For an existing unsigned local Worker with personal-update support. Review the exact target pins, generate a fresh download grant, and run on the Worker terminal while the Worker is online. Stop active work first. Signed installations must use their original signed update path.</p>
          {/^[0-9]+\.[0-9]+\.[0-9]+$/.test(personalDistribution.version) && /^[0-9a-f]{40}$/.test(personalDistribution.commit) && /^[0-9a-f]{64}$/.test(personalDistribution.manifestSha256) && (
            <CommandCopy command={'"$HOME/.local/bin/mcp_worker" personal-update --version ' + personalDistribution.version + ' --commit ' + personalDistribution.commit + ' --manifest-sha256 ' + personalDistribution.manifestSha256} label="Copy personal Linux update" />
          )}

        </section>
      )}

      {personalAvailable && personalDistribution.platforms?.includes('macos') && (
        <section className="min-w-0 space-y-3 rounded-xl border border-border/70 p-3 sm:p-4" data-personal-macos-install>
          <p className="text-sm font-semibold">Personal macOS Quick Install</p>
          <p className="text-xs text-muted-foreground">Use the logged-in user, not sudo. LaunchAgent starts after user login. New machines only. Native lifecycle verification is pending.</p>
          <CommandCopy command={personalCommand('install', 'macos')} label="Copy personal macOS install" />
          <p className="text-xs text-muted-foreground">Existing Personal installation with update-capable maintenance script only. Stop active work, review target pins, enter a fresh download grant. Native update verification pending.</p>
          {/^[0-9]+\.[0-9]+\.[0-9]+$/.test(personalDistribution.version) && /^[0-9a-f]{40}$/.test(personalDistribution.commit) && /^[0-9a-f]{64}$/.test(personalDistribution.manifestSha256) && (
            <CommandCopy command={'sh "$HOME/.local/share/mcp_worker-personal/maintain.sh" --update ' + personalDistribution.version + ' ' + personalDistribution.commit + ' ' + personalDistribution.manifestSha256} label="Copy personal macOS update" />
          )}

        </section>
      )}
      {personalAvailable && personalDistribution.platforms?.includes('windows') && (
        <section className="min-w-0 space-y-3 rounded-xl border border-border/70 p-3 sm:p-4" data-personal-windows-install>
          <p className="text-sm font-semibold">Personal Windows Quick Install</p>
          <p className="text-xs text-muted-foreground">Use non-elevated PowerShell 5.1+ with curl.exe. A limited current-user scheduled task starts after sign-in. Script execution policy remains in force. Native lifecycle verification is pending.</p>
          <CommandCopy command={windowsPersonalCommand} label="Copy personal Windows install" />
          <p className="text-xs text-muted-foreground">Existing Personal installation with update-capable maintenance script only. Stop active work, review target pins, enter a fresh download grant. Native update verification pending.</p>
          {/^[0-9]+\.[0-9]+\.[0-9]+$/.test(personalDistribution.version) && /^[0-9a-f]{40}$/.test(personalDistribution.commit) && /^[0-9a-f]{64}$/.test(personalDistribution.manifestSha256) && (
            <CommandCopy command={'& (Join-Path $env:USERPROFILE ".local/share/mcp_worker-personal/maintain.ps1") -Update ' + personalDistribution.version + ' ' + personalDistribution.commit + ' ' + personalDistribution.manifestSha256} label="Copy personal Windows update" />
          )}

        </section>
      )}
      <p className="text-xs text-muted-foreground">
        Connect directly to this server using an installed Worker. No release or version selection
        is required for login. On a new machine, use the Personal installer when available or a reviewed
        signed package. Enter the one-time token interactively, never in a command.
      </p>
      <OperatingSystemTabs mcpEndpoint={mcpEndpoint} distributionApproved={distributionApproved} />
      <p className="text-xs text-muted-foreground">
        The Personal installer performs enrollment after installation. Existing identity and execution permissions
        remain unchanged. No fallback to an old GitHub Release is used.
      </p>
    </div>
  );
}

export function WorkerLoginGuide({ mcpEndpoint }: { mcpEndpoint: string }) {
  return (
    <div className="min-w-0 space-y-2" data-worker-login-guide>
      <p className="text-sm font-semibold">Log in to enroll this Worker</p>
      <OperatingSystemTabs mcpEndpoint={mcpEndpoint} loginOnly />
    </div>
  );
}
