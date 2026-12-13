# Server prepends pinned metadata. Current-user scheduled task, no elevation.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if ($env:OS -ne 'Windows_NT') { throw 'Windows only.' }
if ($PSVersionTable.PSVersion -lt [Version]"5.1") { throw 'PowerShell 5.1 or newer is required.' }
if ([string]::IsNullOrEmpty($PSCommandPath)) { throw 'Run the downloaded script file.' }
$invokedScript = $PSCommandPath
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Use the intended user in a non-elevated PowerShell session.' }
$sid = $identity.User.Value
$userHome = [IO.Path]::GetFullPath($env:USERPROFILE)
if ($userHome -notmatch '^[A-Za-z]:\\Users\\[A-Za-z0-9_. -]+$') { throw 'A standard local user profile is required.' }
if ($env:MCP_WORKER_WORKER_HOME) { throw 'Custom Worker home requires reviewed maintenance.' }
Remove-Item Env:MCP_WORKER_WORKER_ENROLLMENT_TOKEN -ErrorAction SilentlyContinue
# The architecture of the OS (not a translated PowerShell process).
$architecture = $env:PROCESSOR_ARCHITEW6432
if (-not $architecture) { $architecture = $env:PROCESSOR_ARCHITECTURE }
switch ($architecture.ToUpperInvariant()) {
    'AMD64' { $file = 'worker_mcp-windows-amd64.exe'; $digest = $hashAmd64 }
    'ARM64' { $file = 'worker_mcp-windows-arm64.exe'; $digest = $hashArm64 }
    default { throw 'Unsupported Windows CPU.' }
}
$state = Join-Path $userHome '.mcp_worker'
$root = Join-Path $userHome '.local\share\mcp_worker-personal'
$binary = Join-Path $root 'mcp_worker.exe'
$maintenance = Join-Path $root 'maintain.ps1'
$marker = Join-Path $state 'service-mode'
$pin = Join-Path $state 'personal-artifact-sha256'
$stage = Join-Path $root 'mcp_worker.personal-stage.exe'
$recovery = Join-Path $root 'mcp_worker.personal-recovery'
$failedCandidate = Join-Path $root 'mcp_worker.personal-failed.exe'
$nextPin = Join-Path $state '.personal-next-pin'
$maintenanceLock = Join-Path $root '.personal-maintenance'

$taskName = 'MCP Worker Personal ' + $sid
function Assert-OrdinaryPath([string] $path) {
    $entry = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    if ($null -ne $entry -and ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Reparse point refused.' }
}
foreach ($parent in @($userHome, (Join-Path $userHome '.local'), (Join-Path $userHome '.local\share'), $root, $state)) { Assert-OrdinaryPath $parent }
function Assert-NoTrustRecords {
    foreach ($name in @('release-version','release-commit','release-key-sha256','release-manifest-sha256','release-public-key.pem','local-dev-install')) {
        $candidate = Join-Path $state $name
        Assert-OrdinaryPath $candidate
        if (Test-Path -LiteralPath $candidate) { throw 'Other installation trust records detected.' }
    }
}
function Get-PersonalTask {
    # Do not use a wildcard or suppress an unexpected task-manager failure.
    $tasks = @(Get-ScheduledTask -TaskPath '\' -ErrorAction Stop | Where-Object { $_.TaskName -eq $taskName })
    if ($tasks.Count -gt 1) { throw 'Ambiguous task registration.' }
    if ($tasks.Count -eq 1) { return $tasks[0] }
    return $null
}
function Assert-OwnTask($task) {
    if ($null -eq $task) { throw 'Personal task missing.' }
    $taskSid = $task.Principal.UserId
    if ($taskSid -ne $sid) { $taskSid = (New-Object Security.Principal.NTAccount($taskSid)).Translate([Security.Principal.SecurityIdentifier]).Value }
    if ($taskSid -ne $sid -or $task.Principal.RunLevel.ToString() -ne 'Limited' -or $task.Principal.LogonType.ToString() -ne 'Interactive' -or @($task.Actions).Count -ne 1 -or $task.Actions[0].Execute -ne $binary -or $task.Actions[0].Arguments -ne 'run' -or $task.Actions[0].WorkingDirectory -ne $userHome) { throw 'Personal task definition changed; refusing maintenance.' }
    if (@($task.Triggers).Count -ne 1 -or $task.Triggers[0].CimClass.CimClassName -ne 'MSFT_TaskLogonTrigger') { throw 'Unexpected startup trigger.' }
    $triggerSid = $task.Triggers[0].UserId
    if (-not $triggerSid) { throw 'Unexpected startup scope.' }
    if ($triggerSid -ne $sid) { $triggerSid = (New-Object Security.Principal.NTAccount($triggerSid)).Translate([Security.Principal.SecurityIdentifier]).Value }
    if ($triggerSid -ne $sid) { throw 'Unexpected startup scope.' }
}
function New-PrivateDirectory([string] $path) {
    if (Test-Path -LiteralPath $path) { throw 'Directory already exists.' }
    [void](New-Item -ItemType Directory -Path $path -ErrorAction Stop)
    # The directories are under the owner's local profile; restrict access to
    # that account and SYSTEM. No permissive inherited ACL on grant/state files.
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetOwner($identity.User)
    $acl.SetAccessRuleProtection($true,$false)
    foreach ($account in @($identity.User,(New-Object Security.Principal.SecurityIdentifier('S-1-5-18')))) {
        $rule = New-Object Security.AccessControl.FileSystemAccessRule($account,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $path -AclObject $acl -ErrorAction Stop
}
function Assert-InstalledPersonal {
    if ($invokedScript -ne $maintenance) { throw 'Run installed maintenance script.' }
    Assert-NoTrustRecords
    foreach ($path in @($binary,$marker,$maintenance,$pin)) { Assert-OrdinaryPath $path; if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw 'Personal file missing.' } }
    if (([IO.File]::ReadAllText($marker)).Trim() -ne 'personal-scheduled-task') { throw 'Personal service marker missing.' }
    $installedDigest = ([IO.File]::ReadAllText($pin)).Trim()
    if ($installedDigest -cnotmatch '^[0-9a-f]{64}$' -or (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant() -ne $installedDigest) { throw 'Installed binary differs from pin.' }
}
function Get-InstalledWorkerProcesses {
    # Unknown executable paths cannot establish that replacement is safe.
    $processes = @(Get-CimInstance Win32_Process -Filter "Name='mcp_worker.exe'" -ErrorAction Stop)
    foreach ($process in $processes) {
        if (-not $process.ExecutablePath) { throw 'Worker process path cannot be verified.' }
        if ($process.ExecutablePath -eq $binary) { $process }
    }
}
function Assert-StagedArtifact([string] $expectedDigest) {
    foreach ($path in @($stage,$nextPin)) {
        Assert-OrdinaryPath $path
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw 'Verified stage or digest missing.' }
    }
    if ($expectedDigest -cnotmatch '^[0-9a-f]{64}$' -or ([IO.File]::ReadAllText($nextPin)).Trim() -cne $expectedDigest -or (Get-FileHash -LiteralPath $stage -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expectedDigest) {
        throw 'Staged artifact differs from authenticated digest.'
    }
}
function Stop-PersonalTask {
    $task = Get-PersonalTask
    Assert-OwnTask $task
    $wasRunning = $task.State.ToString() -eq 'Running'
    Disable-ScheduledTask -InputObject $task -ErrorAction Stop | Out-Null
    if ($wasRunning) { Stop-ScheduledTask -InputObject $task -ErrorAction Stop }
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    do {
        Start-Sleep -Milliseconds 250
        $task = Get-PersonalTask
        Assert-OwnTask $task
        $running = @(Get-InstalledWorkerProcesses)
    } while (($task.State.ToString() -ne 'Disabled' -or $running.Count -ne 0) -and [DateTime]::UtcNow -lt $deadline)
    if ($task.State.ToString() -ne 'Disabled' -or $running.Count -ne 0) { throw 'Task disabled state or installed Worker exit not confirmed.' }
}
function Start-PersonalTask {
    $task = Get-PersonalTask
    Assert-OwnTask $task
    Enable-ScheduledTask -InputObject $task -ErrorAction Stop | Out-Null
    Start-ScheduledTask -InputObject (Get-PersonalTask) -ErrorAction Stop
    # Existing Go command checks a fresh authenticated heartbeat receipt.
    $deadline = [DateTime]::UtcNow.AddSeconds(10)
    do {
        Start-Sleep -Milliseconds 250
        $task = Get-PersonalTask
        Assert-OwnTask $task
    } while (($task.State.ToString() -ne 'Running' -or -not (Test-Path -LiteralPath (Join-Path $state 'worker.pid') -PathType Leaf)) -and [DateTime]::UtcNow -lt $deadline)
    if ($task.State.ToString() -ne 'Running') { throw 'Task did not start.' }
    & $binary connection test | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'Worker connection not verified.' }
}
function Recover-BeforeReplacement([bool] $wasRunning, [bool] $wasEnabled) {
    # A failed stop may have disabled the task or left its process alive.
    # Never launch a duplicate or touch a task whose identity has changed.
    try {
        Assert-InstalledPersonal
        $task = Get-PersonalTask
        Assert-OwnTask $task
        $running = @(Get-InstalledWorkerProcesses)
        if ($running.Count -gt 0 -or $task.State.ToString() -eq 'Running') {
            if ($running.Count -eq 1 -and $task.State.ToString() -eq 'Running' -and $wasEnabled) {
                $pidFile = Join-Path $state 'worker.pid'
                Assert-OrdinaryPath $pidFile
                if (([IO.File]::ReadAllText($pidFile)).Trim() -eq [string]$running[0].ProcessId) {
                    # No Start-ScheduledTask in this branch.
                    Enable-ScheduledTask -InputObject $task -ErrorAction Stop | Out-Null
                    & $binary connection test | Out-Host
                    if ($LASTEXITCODE -eq 0) { return 'Previous Worker remains connected; recovery retained.' }
                }
            }
            return 'Previous process or task state uncertain; no restart attempted. Task may be disabled; inspect retained files.'
        }
        if ($task.State.ToString() -notin @('Ready','Disabled')) {
            return 'Previous task state uncertain; no restart attempted. Inspect retained files.'
        }
        if ($wasRunning) {
            Start-PersonalTask
            return 'Previous Worker reconnected; recovery retained.'
        }
        if ($wasEnabled) { Enable-ScheduledTask -InputObject $task -ErrorAction Stop | Out-Null }
        return 'Previous task enable state restored; Worker was not running.'
    } catch {
        return 'Previous service recovery unconfirmed; task may be disabled or stopped. Inspect retained files; no further restart attempted.'
    }
}
if ($args.Count -gt 0 -and ($args[0] -eq '-Update' -or $args[0] -eq '-Uninstall')) {
    Assert-InstalledPersonal
    # CreateNew is exclusive; no overlapping maintenance. Recovery is never overwritten.
    $lockHandle = [IO.File]::Open($maintenanceLock,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {
        foreach ($pending in @($stage,$recovery,$failedCandidate,$nextPin)) {
            Assert-OrdinaryPath $pending
            if (Test-Path -LiteralPath $pending) { throw 'Previous update recovery exists; inspect before retrying.' }
        }
        $task = Get-PersonalTask
        Assert-OwnTask $task
        $wasRunning = $task.State.ToString() -eq 'Running'
        $wasEnabled = $task.State.ToString() -ne 'Disabled'
        if ($args[0] -eq '-Uninstall') {
            if ($args.Count -ne 1) { throw 'Unexpected arguments.' }
            try { Stop-PersonalTask } catch {
                $recoveryStatus = Recover-BeforeReplacement $wasRunning $wasEnabled
                throw "Uninstall stop failed. $recoveryStatus"
            }
            $task = Get-PersonalTask
            Assert-OwnTask $task
            Unregister-ScheduledTask -InputObject $task -Confirm:$false -ErrorAction Stop
            if ($null -ne (Get-PersonalTask)) { throw 'Task removal not confirmed.' }
            Remove-Item -LiteralPath $binary -ErrorAction Stop
            Write-Host 'Personal task removed; enrollment identity retained. Do not re-enroll.'
            return
        }
        if ($args.Count -ne 4) { throw 'Supply version, commit and manifest SHA-256.' }
        if ($task.State.ToString() -ne 'Running') { throw 'Start the installed Worker first.' }
        & $binary personal-stage --version $args[1] --commit $args[2] --manifest-sha256 $args[3]
        if ($LASTEXITCODE -ne 0) { throw 'Artifact staging failed; previous Worker unchanged.' }
        Assert-OrdinaryPath $nextPin
        if (-not (Test-Path -LiteralPath $nextPin -PathType Leaf)) { throw 'Verified staging digest missing.' }
        $nextDigest = ([IO.File]::ReadAllText($nextPin)).Trim()
        Assert-StagedArtifact $nextDigest
        Assert-InstalledPersonal
        try {
            Stop-PersonalTask
            Assert-StagedArtifact $nextDigest
        } catch {
            $recoveryStatus = Recover-BeforeReplacement $wasRunning $wasEnabled
            throw "Pre-replacement maintenance failed. $recoveryStatus"
        }
        # File.Replace operates only after the EXE has stopped and produces a
        # recovery file on the same volume. No self-rename of a running EXE.
        try {
            [IO.File]::Replace($stage,$binary,$recovery)
        } catch {
            if (-not (Test-Path -LiteralPath $recovery)) {
                $recoveryStatus = Recover-BeforeReplacement $wasRunning $wasEnabled
                throw "Replacement failed. $recoveryStatus"
            }
            throw 'Replacement failed; inspect retained files and task before retrying.'
        }
        try {
            if ((Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant() -cne $nextDigest) { throw 'Replaced executable differs from authenticated digest.' }
            Start-PersonalTask
            if (([IO.File]::ReadAllText($nextPin)).Trim() -cne $nextDigest) { throw 'Staged digest changed.' }
            [IO.File]::Replace($nextPin,$pin,$null)
        } catch {
            # Keep recovery if service stop or restoration fails.
            try { Stop-PersonalTask } catch { throw 'Candidate stop unconfirmed; task may be disabled; recovery retained. No restart.' }
            # A partially committed pin must not be silently paired with the old binary.
            Assert-OrdinaryPath $recovery
            Assert-OrdinaryPath $pin
            if ((Get-FileHash -LiteralPath $recovery -Algorithm SHA256).Hash.ToLowerInvariant() -cne ([IO.File]::ReadAllText($pin)).Trim()) { throw 'Recovery binary and current pin disagree; recovery retained.' }
            [IO.File]::Replace($recovery,$binary,$failedCandidate)
            Start-PersonalTask
            Remove-Item -LiteralPath $failedCandidate
            if (Test-Path -LiteralPath $nextPin) { Remove-Item -LiteralPath $nextPin }
            throw 'Candidate failed; previous binary restored and reconnected.'
        }
        Remove-Item -LiteralPath $recovery
        Write-Host 'Personal update complete; identity and Scheduled Task retained.'
        return
    } finally {
        $lockHandle.Dispose()
        Remove-Item -LiteralPath $maintenanceLock
    }
}
if ($args.Count -ne 0) { throw 'Unexpected installer arguments.' }
foreach ($existing in @($state,$root,(Join-Path $userHome '.worker_mcp'),(Join-Path $userHome '.local\share\mcp_worker'),(Join-Path $userHome '.local\share\worker_mcp'),(Join-Path $userHome '.local\bin\mcp_worker.exe'),(Join-Path $userHome '.local\bin\worker_mcp.exe'))) {
    Assert-OrdinaryPath $existing
    if (Test-Path -LiteralPath $existing) { throw 'Existing Worker detected; no replacement.' }
}
if ($null -ne (Get-PersonalTask)) { throw 'Existing personal task detected.' }
$curl = (Get-Command curl.exe -CommandType Application -ErrorAction Stop).Source
$work = Join-Path $userHome ('.mcp-personal-' + [Guid]::NewGuid().ToString('N'))
New-PrivateDirectory $work
$header = Join-Path $work 'auth'
$download = Join-Path $work $file
$grant = $null
try {
    $secret = Read-Host 'One-time enrollment token (hidden)' -AsSecureString
    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
    try { $grant = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer); $secret.Dispose() }
    if ($grant -cnotmatch '^br_enroll_[A-Za-z0-9_-]{43}$') { throw 'Invalid enrollment grant.' }
    [IO.File]::WriteAllText($header,('Authorization: Bearer ' + $grant + "`n"),[Text.Encoding]::ASCII)
    $status = & $curl -q --proto '=https' --max-redirs 0 --connect-timeout 10 --max-time 120 --max-filesize 33554432 -fsS --header ('@' + $header) -o $download -w '%{http_code}' "$origin/worker/personal/artifact/$commit/$digest/$file"
    $downloadExit = $LASTEXITCODE
    Remove-Item -LiteralPath $header -ErrorAction Stop
    if ($downloadExit -ne 0 -or $status -ne '200') { throw 'Authenticated download failed.' }
    if ((Get-FileHash -LiteralPath $download -Algorithm SHA256).Hash.ToLowerInvariant() -ne $digest) { throw 'SHA-256 mismatch.' }
    [void](New-Item -ItemType Directory -Force -Path (Join-Path $userHome '.local\share'))
    New-PrivateDirectory $root
    New-PrivateDirectory $state
    [IO.File]::Copy($download,$binary,$false)
    [IO.File]::Copy($PSCommandPath,$maintenance,$false)
    [IO.File]::WriteAllText($marker,"personal-scheduled-task`n",[Text.Encoding]::ASCII)
    [IO.File]::WriteAllText($pin,($digest + "`n"),[Text.Encoding]::ASCII)
    # Native redirected stdin only: no token on command line or environment.
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = $binary
    $start.Arguments = "login --server $origin --personal-install --no-start"
    $start.UseShellExecute = $false
    $start.RedirectStandardInput = $true
    $start.WorkingDirectory = $userHome
    $process = [Diagnostics.Process]::Start($start)
    try {
        $process.StandardInput.WriteLine($grant)
        $process.StandardInput.Close()
        if (-not $process.WaitForExit(30000)) { $process.Kill(); throw 'Enrollment timed out; inspect retained installation.' }
        if ($process.ExitCode -ne 0) { throw 'Enrollment failed; inspect retained installation.' }
    } finally { $process.Dispose(); $grant = $null }
    $action = New-ScheduledTaskAction -Execute $binary -Argument 'run' -WorkingDirectory $userHome
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $identity.Name
    $taskPrincipal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    [void](Register-ScheduledTask -TaskName $taskName -TaskPath '\' -Action $action -Trigger $trigger -Principal $taskPrincipal -Settings $settings -ErrorAction Stop)
    $task = Get-PersonalTask
    Assert-OwnTask $task
    Start-ScheduledTask -InputObject $task -ErrorAction Stop
    Write-Host "Personal task registered at user sign-in. Verify online status in the dashboard. Remove while retaining identity: & '$maintenance' -Uninstall"
} finally {
    $grant = $null
    foreach ($path in @($header,$download)) { if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -ErrorAction Stop } }
    Remove-Item -LiteralPath $work -ErrorAction Stop
}
