# Manual DEV launch of an independently approved Rust package.
# No download, enrollment, service changes, or replacement of existing state.
param(
    [Parameter(Mandatory=$true)][string] $WorkerHome,
    [Parameter(Mandatory=$true)][string] $Worker,
    [Parameter(Mandatory=$true)][string] $Updater,
    [Parameter(Mandatory=$true)][string] $Approval,
    [Parameter(Mandatory=$true)][string] $ApprovalSha256,
    [Parameter(Mandatory=$true)][string] $WorkerSha256,
    [Parameter(Mandatory=$true)][string] $UpdaterSha256
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if ($env:OS -ne 'Windows_NT' -or $PSVersionTable.PSVersion -lt [Version]'5.1') { throw 'Windows PowerShell 5.1 or newer required.' }
$architecture = $env:PROCESSOR_ARCHITEW6432
if (-not $architecture) { $architecture = $env:PROCESSOR_ARCHITECTURE }
if ($architecture -ne 'AMD64') { throw 'Windows AMD64 required.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run as the intended non-elevated DEV user.' }
foreach ($path in @($WorkerHome,$Worker,$Updater,$Approval)) {
    if ($path -notmatch '^[A-Za-z]:\\' -or [IO.Path]::GetFullPath($path) -cne $path) { throw 'Canonical absolute local paths required.' }
    $entry = Get-Item -LiteralPath $path -Force
    if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point refused.' }
}
if (-not (Test-Path -LiteralPath $WorkerHome -PathType Container) -or
    -not (Test-Path -LiteralPath (Join-Path $WorkerHome 'config.json') -PathType Leaf) -or
    -not (Test-Path -LiteralPath (Join-Path $WorkerHome 'state.json') -PathType Leaf)) { throw 'Prepared isolated DEV enrollment required.' }
function Assert-Pin([string] $Path, [string] $Sha) {
    if ($Sha -cnotmatch '^[0-9a-f]{64}$' -or -not (Test-Path -LiteralPath $Path -PathType Leaf) -or
        (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Sha) { throw 'Independent SHA-256 mismatch.' }
}
Assert-Pin $Approval $ApprovalSha256
Assert-Pin $Worker $WorkerSha256
Assert-Pin $Updater $UpdaterSha256
$package = [IO.Path]::GetDirectoryName($Worker)
Remove-Item Env:MCP_WORKER_WORKER_ENROLLMENT_TOKEN -ErrorAction SilentlyContinue
$env:MCP_WORKER_WORKER_HOME = $WorkerHome
$env:MCP_WORKER_OWNER_APPROVAL = $Approval
$env:MCP_WORKER_OWNER_APPROVAL_SHA256 = $ApprovalSha256
$env:MCP_WORKER_RELEASE_DIR = $package
# Existing Worker verifier checks native ACL, provenance and enrollment binding.
& $Worker compat-check $Updater
if ($LASTEXITCODE -ne 0) { throw 'Candidate verification failed.' }
Write-Host 'Verified candidate; starting foreground Worker. Confirm online status at DEV Gateway.'
& $Worker run-owner $WorkerHome $Approval $ApprovalSha256 $package
if ($LASTEXITCODE -ne 0) { throw 'Worker startup/session failed.' }
