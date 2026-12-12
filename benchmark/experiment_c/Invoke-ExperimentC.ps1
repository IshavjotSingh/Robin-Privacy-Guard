param(
    [ValidateSet('Validate', 'Plan', 'Run', 'RobotsPlan', 'Robots', 'Stop', 'DemoPlan', 'Demo', 'DemoStop')]
    [string]$Action = 'Validate',
    [ValidatePattern('\A[a-zA-Z0-9][a-zA-Z0-9-]{0,47}\z')]
    [string]$RunId,
    [switch]$IncludeOptional,
    [switch]$VerifyEvidence
)

function Confirm-Freeze([string]$Root) {
    $freeze = Get-Content -Raw -LiteralPath (Join-Path $Root 'benchmark/expanded/preparation/step27_freeze.json') | ConvertFrom-Json
    foreach ($file in $freeze.implementation_sha256.PSObject.Properties) {
        if ((Get-FileHash -LiteralPath (Join-Path $Root $file.Name) -Algorithm SHA256).Hash -ne $file.Value) {
            throw "Frozen file hash changed for $($file.Name)."
        }
    }
    $robin = Join-Path $Root 'robin'
    $head = git -C $robin rev-parse HEAD
    if ($LASTEXITCODE -ne 0 -or $head -cne $freeze.robin_commit) { throw 'Pinned Robin commit mismatch.' }
    $status = git -C $robin --no-optional-locks status --short --untracked-files=all
    if ($LASTEXITCODE -ne 0 -or $status) { throw 'Robin checkout must be clean.' }
    $blob = git -C $robin rev-parse HEAD:scrape.py
    if ($LASTEXITCODE -ne 0) { throw 'Could not read the pinned Robin scrape.py blob ID.' }
    $workingBlob = git -C $robin hash-object scrape.py
    if ($LASTEXITCODE -ne 0 -or $workingBlob -cne $blob) { throw 'Robin scrape.py differs from the pinned blob.' }
    $freeze
}

function Confirm-Client {
    if ((Get-NetAdapter -Name ProTUN).Status -ne 'Up') { throw 'Proton tunnel ProTUN is down.' }
    $listeners = @(Get-NetTCPConnection -State Listen | Where-Object LocalPort -eq 9150)
    if ($listeners.Count -ne 1 -or $listeners[0].LocalAddress -ne '127.0.0.1') {
        throw 'Expected a single IPv4 loopback SOCKS listener on port 9150.'
    }
    $client = Get-Process -Id $listeners[0].OwningProcess
    if ($client.Path -ne 'D:\Tor Browser\Browser\TorBrowser\Tor\tor.exe') { throw 'Tor Browser must own the SOCKS listener.' }
    "$($client.Id)/$($client.StartTime.ToUniversalTime().Ticks)"
}

function Confirm-FirewallProfiles {
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    if ($profiles.Count -ne 3 -or @($profiles | Where-Object {
        $_.Enabled -ne 'True' -or $_.AllowLocalFirewallRules -ne 'True'
    }).Count -or @(Get-Service BFE,MpsSvc | Where-Object Status -ne Running).Count) {
        throw 'Firewall profiles or services could not be verified.'
    }
}

function Get-ActiveInterpreterRule([string]$Name) {
    try {
        $active = @(Get-NetFirewallRule -Name $Name -PolicyStore ActiveStore -ErrorAction Stop)
    } catch [OperationCanceledException] {
        # A CIM query can be canceled after rule creation. Repeat only the local read.
        Write-Warning "Windows canceled the firewall verification query for $Name. Rechecking the active rule once."
        $active = @(Get-NetFirewallRule -Name $Name -PolicyStore ActiveStore -ErrorAction Stop)
    }
    $active
}

function Confirm-FirewallRule([string]$Name, [string]$Executable) {
    try { $activeRules = @(Get-ActiveInterpreterRule $Name) }
    catch { throw "Could not verify active firewall rule $Name for $Executable. $($_.Exception.Message)" }
    if ($activeRules.Count -ne 1) { throw "Expected exactly one active firewall rule named $Name for $Executable." }
    $rule = $activeRules[0]
    $app = $rule | Get-NetFirewallApplicationFilter
    $address = $rule | Get-NetFirewallAddressFilter
    $port = $rule | Get-NetFirewallPortFilter
    if ($rule.Enabled -ne 'True' -or $rule.Direction -ne 'Outbound' -or $rule.Action -ne 'Block' -or
        $rule.Profile -ne 'Any' -or $app.Program -ne $Executable -or
        ($address.RemoteAddress -join ',') -ne 'Any' -or ($address.LocalAddress -join ',') -ne 'Any' -or
        $port.Protocol -ne 'Any' -or $port.LocalPort -ne 'Any' -or $port.RemotePort -ne 'Any') {
        throw 'Interpreter outbound block did not match the expected active policy.'
    }
}

function Clear-FirewallRules($Rules) {
    if (!$Rules.Count) { return }
    $persistent = @(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.Name -in $Rules.Keys })
    foreach ($rule in $persistent) {
        try { Remove-NetFirewallRule -PolicyStore PersistentStore -Name $rule.Name -ErrorAction Stop }
        catch { Write-Warning "Could not remove firewall rule $($rule.Name)." }
    }
    foreach ($store in 'PersistentStore', 'ActiveStore') {
        if (@(Get-NetFirewallRule -PolicyStore $store | Where-Object { $_.Name -in $Rules.Keys }).Count) {
            throw "Experiment C firewall cleanup was incomplete. Rule names are $($Rules.Keys -join ', ')."
        }
    }
}

function Stop-CaptureWorker($State) {
    $process = $State.process
    if ($null -eq $process) { return }
    if (!$process.HasExited) {
        try { $process.Kill() }
        catch {
            # The worker may exit between reading HasExited and calling Kill.
            if (!$process.WaitForExit(1000)) { throw }
        }
    }
    if (!$process.WaitForExit(10000)) { throw 'Could not confirm that the capture worker stopped.' }
    $process.Dispose()
    $State.process = $null
}

function Invoke-WithFirewall([string[]]$Executables, [scriptblock]$Work) {
    $rules = [ordered]@{}
    $state = @{ process = $null }
    try {
        Confirm-FirewallProfiles
        $stale = @(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object Name -like 'RobinExperimentC-*')
        if ($stale.Count) { throw "An earlier Experiment C launcher left firewall rules. Review $($stale.Name -join ', ')." }
        foreach ($exe in $Executables | Select-Object -Unique) {
            $name = 'RobinExperimentC-' + [guid]::NewGuid().ToString('N')
            $rules[$name] = $exe
            New-NetFirewallRule -Name $name -DisplayName $name -Direction Outbound -Action Block `
                -Enabled True -Profile Any -Program $exe -PolicyStore PersistentStore | Out-Null
            Confirm-FirewallRule $name $exe
        }
        & $Work $state $rules
    } finally {
        try { Stop-CaptureWorker $state }
        catch { throw "Could not stop the worker. Its firewall blocks are still active. Rule names are $($rules.Keys -join ', ')." }
        Clear-FirewallRules $rules
    }
}

function Assert-Running([string]$StopPath) {
    if (Test-Path -LiteralPath $StopPath) {
        $stop = [OperationCanceledException]::new('Experiment C stop requested.')
        $stop.Data['ExperimentCStopRequested'] = $true
        throw $stop
    }
}

function Wait-RequestInterval([string]$StopPath, $Clock = [Diagnostics.Stopwatch]::StartNew()) {
    while ($clock.Elapsed.TotalSeconds -lt 60) {
        Assert-Running $StopPath
        Start-Sleep -Milliseconds 200
    }
}

function Get-GateState([IO.FileStream]$Gate) {
    if (!$Gate.Length) { return 'fresh' }
    if ($Gate.Length -ne 1) { throw 'Invalid Experiment C request gate.' }
    $Gate.Position = 0
    switch ($Gate.ReadByte()) {
        1 { return 'in_flight' }
        2 { return 'idle' }
        default { throw 'Invalid Experiment C request gate.' }
    }
}

function Set-GateState([IO.FileStream]$Gate, [byte]$State) {
    $Gate.Position = 0
    $Gate.WriteByte($State)
    $Gate.Flush($true)
}

function Invoke-PacedAttempt([IO.FileStream]$Gate, [string]$StopPath, $State, [scriptblock]$Work) {
    $phase = Get-GateState $Gate
    if ($phase -eq 'in_flight') { throw 'An earlier capture did not confirm shutdown. Review its worker and firewall state before another run.' }
    if ($phase -eq 'idle') { Wait-RequestInterval $StopPath }
    Assert-Running $StopPath
    Set-GateState $Gate 1
    try { & $Work }
    finally {
        if ($null -eq $State.process) { Set-GateState $Gate 2 }
    }
}

function Read-ControlMessage($Process, [int]$Seconds, [string]$StopPath, $Clock, [string]$ClientStamp) {
    Assert-Running $StopPath
    $line = $Process.StandardOutput.ReadLineAsync()
    $nextClientCheck = $Clock.Elapsed.TotalSeconds + 2
    while (!$line.Wait(250)) {
        Assert-Running $StopPath
        if ($Clock.Elapsed.TotalSeconds -ge $Seconds) { throw 'Experiment C worker exceeded its time limit.' }
        if ($ClientStamp -and $Clock.Elapsed.TotalSeconds -ge $nextClientCheck) {
            if ((Confirm-Client) -cne $ClientStamp) { throw 'The Tor Browser client changed during capture.' }
            $nextClientCheck = $Clock.Elapsed.TotalSeconds + 2
        }
    }
    if (!$line.Result) {
        $exitDetail = if ($Process -is [Diagnostics.Process] -and $Process.WaitForExit(1000)) { " Exit code $($Process.ExitCode)." } else { '' }
        throw "Experiment C worker closed its control pipe without a result.$exitDetail"
    }
    try { $line.Result | ConvertFrom-Json }
    catch { throw 'Experiment C worker emitted an invalid control message.' }
}

function Receive-TargetMessages($Target, [string]$StopPath, $Process, $Rows, [string]$ClientStamp) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $reviewing = $false
    $previous = 'starting'
    while ($true) {
        $seconds = if ($reviewing) { 1800 } else { 55 }
        $stamp = if ($reviewing) { '' } else { $ClientStamp }
        $message = Read-ControlMessage $Process $seconds $StopPath $clock $stamp
        if ($message.kind -ceq 'error') {
            if ($message.phase -ceq 'startup' -and $previous -eq 'starting') {
                $Rows[$Target.target_id].outcome = 'worker_start_failed'
                $Rows[$Target.target_id].attempted = $false
            }
            throw "Experiment C worker failed. $($message.message)"
        }
        if ($message.row.target_id -cne $Target.target_id -or $message.row.url -cne $Target.url) {
            throw 'Worker metadata did not match the approved URL.'
        }
        if ($message.kind -ceq 'result') {
            $Rows[$Target.target_id] = $message.row
            return
        }
        $expected = switch ($previous) {
            'starting' { 'attempt' }
            'attempt' { 'headers' }
            'headers' { 'review' }
        }
        if (!$expected -or $message.kind -cne $expected) { throw 'Unexpected worker capture phase.' }
        if ($message.kind -ceq 'review') {
            $reviewing = $true
            $clock.Restart()
        } else {
            $message.row.outcome = 'capture_interrupted'
        }
        $Rows[$Target.target_id] = $message.row
        $previous = $message.kind
    }
}

function Invoke-TargetWorker($Target, $Plan, [string]$StopPath, $State, $Rows, [string]$ClientStamp) {
    Assert-Running $StopPath
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $basePython
    $workerAction = switch ($Action) {
        'Robots' { '--robots-check' }
        'Demo' { '--demo-capture' }
        'Run' { '--capture' }
    }
    $info.Arguments = '-I -S -B "' + $workerScript + '" ' + $workerAction + ' ' + $Target.target_id + ' --manifest-sha256 ' + $Plan.manifest_sha256
    if ($IncludeOptional) { $info.Arguments += ' --include-optional' }
    if ($Action -ne 'Robots') {
        $info.Arguments += ' --run-id ' + $RunId
        if ($VerifyEvidence) { $info.Arguments += ' --verify-evidence' }
    }
    if ($Action -eq 'Demo') { $info.Arguments += ' --demo-sha256 ' + $Plan.demo_sha256 }
    $info.WorkingDirectory = $PSScriptRoot
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.EnvironmentVariables.Clear()
    $info.EnvironmentVariables['SystemRoot'] = $env:SystemRoot
    $info.EnvironmentVariables['WINDIR'] = $env:WINDIR
    $info.EnvironmentVariables['PYTHON_DOTENV_DISABLED'] = '1'
    $info.EnvironmentVariables['EXPERIMENT_C_LAUNCHER'] = '1'

    $Rows[$Target.target_id].outcome = 'capture_interrupted'
    $Rows[$Target.target_id].attempted = $null
    try {
        try { $State.process = [Diagnostics.Process]::Start($info) }
        catch {
            $Rows[$Target.target_id].outcome = 'worker_start_failed'
            $Rows[$Target.target_id].attempted = $false
            throw "Could not start the Experiment C Python worker. $($_.Exception.Message)"
        }
        Receive-TargetMessages $Target $StopPath $State.process $Rows $ClientStamp
        if (!$State.process.WaitForExit(5000)) { throw 'Experiment C worker did not exit after returning a result.' }
        if ($State.process.ExitCode -ne 0) { throw "Experiment C worker exited with code $($State.process.ExitCode) after returning a result." }
    } finally { Stop-CaptureWorker $State }
}

function Confirm-PlainDirectory([string]$Path) {
    $item = Get-Item -Force -LiteralPath $Path
    if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Expected an ordinary directory at $Path."
    }
}

function Write-Results([string]$Path, $Report) {
    $utf8 = [Text.UTF8Encoding]::new($false)
    $json = $Report | ConvertTo-Json -Depth 12
    $jsonPath = Join-Path $Path 'results.json'
    if ($Report.mode -in @('robots', 'demo')) {
        [IO.File]::WriteAllText("$jsonPath.pending", $json + [Environment]::NewLine, $utf8)
        [IO.File]::Move("$jsonPath.pending", $jsonPath)
        return
    }
    $csv = @($Report.rows | Select-Object target_id,url,approved,attempted,started_at_utc,outcome,http_status,headers_received,available,`
        response_headers_ms,body_bytes,extracted_chars,protected_chars,privacy_guard_ms,withheld,withheld_chars,redaction_count,`
        detection_count,adjudicated_detections,false_positives,evidence_review_method,evidence_original_present,evidence_comparable,evidence_preserved,`
        @{ Name='detection_categories'; Expression={ if ($null -ne $_.detection_categories) { ConvertTo-Json -InputObject $_.detection_categories -Compress } } },`
        @{ Name='validation_issues'; Expression={ if ($null -ne $_.validation_issues) { ConvertTo-Json -InputObject $_.validation_issues -Compress } } },`
        @{ Name='detections'; Expression={ if ($null -ne $_.detections) { ConvertTo-Json -InputObject $_.detections -Compress } } },`
        @{ Name='evidence'; Expression={ if ($null -ne $_.evidence) { ConvertTo-Json -InputObject $_.evidence -Compress } } } | ConvertTo-Csv -NoTypeInformation)
    $csvPath = Join-Path $Path 'results.csv'
    [IO.File]::WriteAllText("$jsonPath.pending", $json + [Environment]::NewLine, $utf8)
    [IO.File]::WriteAllLines("$csvPath.pending", [string[]]$csv, $utf8)
    [IO.File]::Move("$csvPath.pending", $csvPath)
    [IO.File]::Move("$jsonPath.pending", $jsonPath)
}

function Request-Stop([string]$RunPath) {
    Confirm-PlainDirectory $RunPath
    $signal = [IO.File]::Open((Join-Path $RunPath 'stop'), 'OpenOrCreate', 'Write', 'ReadWrite')
    $signal.Dispose()
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $result = Join-Path $RunPath 'results.json'
    while (!(Test-Path -LiteralPath $result -PathType Leaf)) {
        if ($clock.Elapsed.TotalSeconds -ge 30) { throw 'Stop was signalled. The launcher has yet to confirm cleanup.' }
        Start-Sleep -Milliseconds 250
    }
    $report = Get-Content -Raw -LiteralPath $result | ConvertFrom-Json
    if ($report.status -eq 'failed') { throw 'The launcher reported a failure. Check its console and run results.' }
    Write-Output "Experiment C run ended as $($report.status)."
}

if ($MyInvocation.InvocationName -eq '.') { return }
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$resultsRoot = Join-Path $PSScriptRoot 'runs'
$demoMode = $Action -in @('DemoPlan', 'Demo', 'DemoStop')
$demoRoot = Join-Path $PSScriptRoot 'demo'
$demoRuns = Join-Path $demoRoot 'runs'
if ($Action -in @('Run', 'Robots', 'Stop', 'Demo', 'DemoStop') -and !$RunId) { throw 'This action requires -RunId.' }
if ($Action -eq 'Stop') { Request-Stop (Join-Path $resultsRoot $RunId); return }
if ($demoMode) { Confirm-PlainDirectory $demoRoot }
if ($Action -eq 'DemoStop') {
    Confirm-PlainDirectory $demoRuns
    Request-Stop (Join-Path $demoRuns $RunId)
    return
}

$venvPython = (Resolve-Path -LiteralPath (Join-Path $root '.venv/Scripts/python.exe')).Path
$entry = @(Get-Content -LiteralPath (Join-Path $root '.venv/pyvenv.cfg') | Where-Object { $_ -match '^executable\s*=' })
if ($entry.Count -ne 1) { throw 'Expected a single base interpreter in pyvenv.cfg.' }
$basePython = (Resolve-Path -LiteralPath (($entry[0] -split '=', 2)[1]).Trim()).Path
$workerScript = Join-Path $PSScriptRoot 'experiment_c.py'
$freeze = Confirm-Freeze $root

if ($Action -eq 'Validate') {
    & $basePython -I -S -B $workerScript --test
    if ($LASTEXITCODE -ne 0) { throw 'Offline Python validation failed.' }
    & (Join-Path $PSScriptRoot 'test_launcher.ps1')
    Write-Output 'Experiment C offline validation passed.'
    return
}

$robotsMode = $Action -in @('RobotsPlan', 'Robots')
if ($robotsMode -and $IncludeOptional) { throw 'Robots checks are limited to the two verified primary origins.' }
if ($demoMode -and $IncludeOptional) { throw 'The demonstration is limited to Tor Project Community.' }
$planKind = if ($demoMode) { 'demo_plan' } elseif ($robotsMode) { 'robots_plan' } else { 'plan' }
$options = @('--' + $planKind.Replace('_', '-'))
if ($IncludeOptional) { $options += '--include-optional' }
$json = & $basePython -I -S -B $workerScript @options
if ($LASTEXITCODE -ne 0) { throw 'Target manifest validation failed.' }
$plan = $json | ConvertFrom-Json
if ($plan.kind -cne $planKind -or $plan.manifest_sha256 -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Invalid collection plan.' }
if ($demoMode -and $plan.demo_sha256 -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Invalid demonstration authorization digest.' }
if ($Action -in @('Plan', 'DemoPlan')) { $plan.targets | Format-List target_id,approved,url,approved_run_id; return }
if ($Action -eq 'RobotsPlan') { $plan.targets | Format-List target_id,policy_check_allowed,url,article_path; return }
$permittedField = if ($robotsMode) { 'policy_check_allowed' } else { 'approved' }
$permitted = @($plan.targets | Where-Object $permittedField)
if (!$permitted.Count) {
    if ($demoMode) { throw 'The demonstration requires a separate recorded execution approval.' }
    throw 'No selected target is cleared for this action.'
}
if (!$robotsMode -and @($permitted | Where-Object { $_.approved_run_id -and $_.approved_run_id -cne $RunId }).Count) {
    throw 'An access decision is limited to a different run ID.'
}
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Live actions require an elevated PowerShell window for temporary interpreter firewall blocks.'
}
$client = Confirm-Client

if (!(Test-Path -LiteralPath $resultsRoot)) { New-Item -ItemType Directory -Path $resultsRoot -Force | Out-Null }
Confirm-PlainDirectory $resultsRoot
$runRoot = $resultsRoot
if ($demoMode) {
    if (!(Test-Path -LiteralPath $demoRuns)) { New-Item -ItemType Directory -Path $demoRuns | Out-Null }
    Confirm-PlainDirectory $demoRuns
    $runRoot = $demoRuns
}
$gatePath = Join-Path $resultsRoot 'request-gate'
if ((Test-Path -LiteralPath $gatePath) -and ((Get-Item -LiteralPath $gatePath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Unexpected link at the Experiment C request gate.'
}
$gate = [IO.File]::Open($gatePath, 'OpenOrCreate', 'ReadWrite', 'None')
try {
    if ((Get-GateState $gate) -eq 'in_flight') { throw 'An earlier capture did not confirm shutdown. Review its worker and firewall state.' }
    $runPath = Join-Path $runRoot $RunId
    New-Item -ItemType Directory -Path $runPath | Out-Null
    Confirm-PlainDirectory $runPath
    $stopPath = Join-Path $runPath 'stop'
    $rows = [ordered]@{}
    foreach ($target in $plan.targets) {
        $outcome = if ($target.$permittedField) { 'not_started' } elseif ($robotsMode) { 'eligibility_blocked' } else { 'approval_blocked' }
        $row = [ordered]@{ target_id=$target.target_id; url=$target.url; outcome=$outcome; attempted=$false }
        if ($robotsMode) {
            $row.article_path = $target.article_path
            $row.http_status = $null
            $row.robots_article_permitted = $null
        }
        $rows[$target.target_id] = [pscustomobject]$row
    }
    $report = [ordered]@{ schema_version=1; run_id=$RunId; manifest_sha256=$plan.manifest_sha256;
        robin_commit=$freeze.robin_commit; guard_sha256=$freeze.implementation_sha256.'src/privacy_guard.py'; status='failed'; rows=@() }
    if ($robotsMode) { $report.mode = 'robots' }
    if ($demoMode) { $report.mode = 'demo'; $report.demo_sha256 = $plan.demo_sha256 }
    $progress = @{ stage = 'temporary firewall setup and validation' }
    try {
        Write-Host 'Setting up and verifying temporary firewall blocks.'
        Invoke-WithFirewall @($venvPython, $basePython) {
            param($state, $rules)
            foreach ($target in $permitted) {
                $progress.stage = 'request interval and stop check'
                if ((Get-GateState $gate) -eq 'idle') { Write-Host 'Waiting for the 60-second request interval.' }
                Invoke-PacedAttempt $gate $stopPath $state {
                    Assert-Running $stopPath
                    $progress.stage = 'Tor listener and active firewall recheck'
                    if ((Confirm-Client) -cne $client) { throw 'The Tor Browser client changed during the run.' }
                    Confirm-FirewallProfiles
                    foreach ($name in $rules.Keys) { Confirm-FirewallRule $name $rules[$name] }
                    $progress.stage = 'Python worker startup and capture'
                    Write-Host "Starting Python capture for $($target.url)."
                    Invoke-TargetWorker $target $plan $stopPath $state $rows $client
                    if ($rows[$target.target_id].outcome -in @('network_policy_denied', 'request_policy_refused', 'proxy_unavailable')) {
                        throw "Experiment C stopped after a transport safety check failed ($($rows[$target.target_id].outcome))."
                    }
                }
            }
            $progress.stage = 'temporary firewall cleanup'
        }
        $report.status = 'completed'
    } catch {
        if ($_.Exception.Data['ExperimentCStopRequested']) { $report.status = 'stopped' }
        else {
            $report.failure = [ordered]@{ stage=$progress.stage; message=$_.Exception.Message }
            throw
        }
    } finally {
        try { [void](Confirm-Freeze $root) }
        catch {
            $report.status = 'failed'
            $report.integrity_failure = $_.Exception.Message
            throw
        }
        finally {
            if ($report.status -eq 'failed') {
                if (!$report.failure) {
                    $detail = if ($report.integrity_failure) { $report.integrity_failure } else { 'PowerShell interrupted the launcher before it returned an error record.' }
                    $stage = if ($report.integrity_failure) { 'frozen implementation integrity check' } else { $progress.stage }
                    $report.failure = [ordered]@{ stage=$stage; message=$detail }
                }
                [Console]::Error.WriteLine("Experiment C failed during $($report.failure.stage). $($report.failure.message)")
            }
            $report.rows = @($plan.targets | ForEach-Object {
                $row = $rows[$_.target_id]
                if (!$row.PSObject.Properties[$permittedField]) {
                    $row | Add-Member -NotePropertyName $permittedField -NotePropertyValue $_.$permittedField
                }
                $row
            })
            Write-Results $runPath $report
            Write-Host "Experiment C $($report.status). Metadata written to $runPath."
        }
    }
} finally { $gate.Dispose() }
