# PowerShell Core on Linux. Actual parser, filesystem and function execution;
# Windows task manager and Worker executable are deliberately mocked.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile('/installer.ps1',[ref]$tokens,[ref]$parseErrors)
if ($parseErrors.Count -ne 0) { throw ($parseErrors | Out-String) }
Write-Host "PASS: PowerShell $($PSVersionTable.PSVersion) parser accepts full installer"
$names = @('Assert-OrdinaryPath','Assert-NoTrustRecords','Assert-OwnTask','Assert-InstalledPersonal','Get-InstalledWorkerProcesses','Assert-StagedArtifact','Stop-PersonalTask','Start-PersonalTask','Recover-BeforeReplacement')
foreach ($name in $names) {
    $definition = @($ast.FindAll({param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name},$true))
    if ($definition.Count -ne 1) { throw "Unexpected function count: $name" }
    . ([scriptblock]::Create($definition[0].Extent.Text))
}
function Assert-That([bool] $condition,[string] $message) { if (-not $condition) { throw $message } }
function Expect-Failure([scriptblock] $action,[string] $message) {
    $failed = $false
    try { & $action } catch { $failed = $_.Exception.Message.Contains($message) }
    Assert-That $failed "Expected refusal: $message"
}
$root = '/tmp/personal-mock'
$state = Join-Path $root 'state'
$userHome = $root
New-Item -ItemType Directory -Path $state | Out-Null
$binary = Join-Path $root 'worker'
$maintenance = Join-Path $root 'maintain.ps1'
$invokedScript = $maintenance
$marker = Join-Path $state 'service-mode'
$pin = Join-Path $state 'personal-artifact-sha256'
$stage = Join-Path $root 'stage'
$nextPin = Join-Path $state '.personal-next-pin'
$sid = 'synthetic-sid'
# Single-quoted shell text avoids PowerShell interpolation of shell arguments.
[IO.File]::WriteAllText($binary,('#!/bin/sh' + "`n" + '[ "$1" = connection ] && [ "$2" = test ]' + "`n"))
& chmod 700 $binary
[IO.File]::WriteAllText($maintenance,'fixture')
[IO.File]::WriteAllText($marker,'personal-scheduled-task')
$oldDigest = (Get-FileHash $binary -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllText($pin,$oldDigest)
[IO.File]::WriteAllText($stage,'candidate')
$expectedDigest = (Get-FileHash $stage -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllText($nextPin,$expectedDigest)
Assert-InstalledPersonal
Assert-StagedArtifact $expectedDigest
[IO.File]::AppendAllText($stage,'changed')
Expect-Failure { Assert-StagedArtifact $expectedDigest } 'differs from authenticated digest'
[IO.File]::WriteAllText($stage,'candidate')
[IO.File]::WriteAllText($nextPin,('0' * 64))
Expect-Failure { Assert-StagedArtifact $expectedDigest } 'differs from authenticated digest'
[IO.File]::WriteAllText($nextPin,$expectedDigest)
[IO.File]::WriteAllText((Join-Path $state 'release-version'),'signed fixture')
Expect-Failure { Assert-InstalledPersonal } 'Other installation trust records'
Remove-Item -LiteralPath (Join-Path $state 'release-version')
Write-Host 'PASS: actual PowerShell checksum handoff refuses modified stage/pin; signed trust records refused'
$script:task = [pscustomobject]@{
    State='Running'
    Principal=[pscustomobject]@{ UserId=$sid; RunLevel='Limited'; LogonType='Interactive' }
    Actions=@([pscustomobject]@{ Execute=$binary; Arguments='run'; WorkingDirectory=$userHome })
    Triggers=@([pscustomobject]@{ UserId=$sid; CimClass=[pscustomobject]@{ CimClassName='MSFT_TaskLogonTrigger' } })
}
$script:processes = @()
$script:starts = 0
$script:stops = 0
$script:enables = 0
$script:stopFault = $false
function Get-PersonalTask { return $script:task }
function Get-CimInstance { param($ClassName,$Filter,$ErrorAction) return $script:processes }
function Disable-ScheduledTask { param($InputObject,$ErrorAction) $script:task.State='Disabled' }
function Stop-ScheduledTask { param($InputObject,$ErrorAction)
    $script:stops++
    if ($script:stopFault) { throw 'mock stop failed' }
    $script:processes=@()
}
function Enable-ScheduledTask { param($InputObject,$ErrorAction) $script:enables++; if ($script:task.State -eq 'Disabled') { $script:task.State='Ready' } }
function Start-ScheduledTask { param($InputObject,$ErrorAction)
    $script:starts++
    $script:task.State='Running'
    $script:processes=@([pscustomobject]@{ ExecutablePath=$binary; ProcessId=321 })
    [IO.File]::WriteAllText((Join-Path $state 'worker.pid'),'321')
}
$script:task.Actions[0].Arguments='unexpected'
Expect-Failure { Assert-OwnTask $script:task } 'definition changed'
$script:task.Actions[0].Arguments='run'
$script:task.Triggers[0].UserId=''
Expect-Failure { Assert-OwnTask $script:task } 'Unexpected startup scope'
$script:task.Triggers[0].UserId=$sid
Write-Host 'PASS: actual task identity guard rejects altered arguments and trigger scope in mock'
$script:task.State='Running'
$script:processes=@([pscustomobject]@{ ExecutablePath=$binary; ProcessId=321 })
[IO.File]::WriteAllText((Join-Path $state 'worker.pid'),'321')
$script:stopFault=$true
Expect-Failure { Stop-PersonalTask } 'mock stop failed'
Assert-That ($script:task.State -eq 'Disabled') 'stop failure fixture did not disable task'
$result=Recover-BeforeReplacement $true $true
Assert-That ($result -match 'uncertain' -and $script:starts -eq 0) 'live disabled task restarted'
$script:task.State='Running'
$result=Recover-BeforeReplacement $true $true
Assert-That ($result -match 'remains connected' -and $script:starts -eq 0) 'existing process restarted'
$script:processes=@()
$script:task.State='Queued'
$result=Recover-BeforeReplacement $true $true
Assert-That ($result -match 'uncertain' -and $script:starts -eq 0) 'queued task restarted'
$script:task.State='Disabled'
$result=Recover-BeforeReplacement $true $true
Assert-That ($result -match 'reconnected' -and $script:starts -eq 1) 'safe disabled task did not recover'
$script:processes=@([pscustomobject]@{ ExecutablePath=$null; ProcessId=321 })
$result=Recover-BeforeReplacement $true $true
Assert-That ($result -match 'unconfirmed' -and $script:starts -eq 1) 'unobservable process triggered restart'
Write-Host 'PASS: actual PowerShell recovery with mocked task manager refuses uncertain process/queued state, reconnects verified old Worker'
# Verify actual .NET File.Replace semantics in this Linux filesystem only.
$destination = Join-Path $root 'dest'
$incoming = Join-Path $root 'incoming'
$recovery = Join-Path $root 'recovery'
$failed = Join-Path $root 'failed'
[IO.File]::WriteAllText($destination,'old')
[IO.File]::WriteAllText($incoming,'new')
[IO.File]::Replace($incoming,$destination,$recovery)
Assert-That (([IO.File]::ReadAllText($destination) -eq 'new') -and ([IO.File]::ReadAllText($recovery) -eq 'old')) 'replace failed'
[IO.File]::Replace($recovery,$destination,$failed)
Assert-That (([IO.File]::ReadAllText($destination) -eq 'old') -and ([IO.File]::ReadAllText($failed) -eq 'new')) 'rollback failed'
Write-Host 'PASS: .NET File.Replace recovery/restore on Linux filesystem (NOT NTFS)'
