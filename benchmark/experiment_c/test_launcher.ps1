$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Invoke-ExperimentC.ps1')

function Assert-That([bool]$Condition, [string]$Message) {
    if (!$Condition) { throw $Message }
}

function Assert-Throws([scriptblock]$Work, [string]$Pattern) {
    $message = $null
    try { & $Work } catch { $message = $_.Exception.Message }
    Assert-That ($message -like $Pattern) "Expected failure matching $Pattern. Received $message."
}

# Every firewall command used by the launcher resolves to an in-memory fake in this script.
function Get-NetFirewallProfile([string]$PolicyStore) {
    'Domain', 'Private', 'Public' | ForEach-Object { [pscustomobject]@{ Enabled='True'; AllowLocalFirewallRules='True' } }
}
function Get-Service([string[]]$Name) { $Name | ForEach-Object { [pscustomobject]@{ Status='Running' } } }
function New-NetFirewallRule {
    param($Name, $DisplayName, $Direction, $Action, $Enabled, $Profile, $Program, $PolicyStore)
    $mock.creates++
    $ruleProgram = if ($mock.failVerification -eq $mock.creates) { 'wrong executable' } else { $Program }
    $mock.rules[$Name] = [pscustomobject]@{ Name=$Name; Direction=$Direction; Action=$Action; Enabled=$Enabled; Profile=$Profile; Program=$ruleProgram }
    if ($mock.failCreation -eq $mock.creates) { throw 'Mock creation failed after adding the rule.' }
    $mock.rules[$Name]
}
function Get-NetFirewallRule($Name, $PolicyStore) {
    if ($Name) {
        $rule = $mock.rules[$Name]
        if ($PolicyStore -eq 'ActiveStore' -and $rule.Program -eq 'C:\offline\base.exe') {
            $mock.baseReads++
            if ($mock.baseReads -le $mock.cancelBaseReads) {
                $rule
                throw [OperationCanceledException]::new('Mock CIM query canceled.')
            }
        }
        $rule
    } else { $mock.rules.Values }
}
function Get-NetFirewallApplicationFilter { process { [pscustomobject]@{ Program=$_.Program } } }
function Get-NetFirewallAddressFilter { process { [pscustomobject]@{ LocalAddress='Any'; RemoteAddress='Any' } } }
function Get-NetFirewallPortFilter { process { [pscustomobject]@{ Protocol='Any'; LocalPort='Any'; RemotePort='Any' } } }
function Remove-NetFirewallRule {
    [CmdletBinding()]
    param($Name, $PolicyStore)
    $mock.removals++
    if ($mock.worker -and !$mock.worker.HasExited) { throw 'Rules were removed before stopping the worker.' }
    if ($mock.failRemoval -eq $mock.removals) { throw 'Mock removal failed.' }
    $mock.rules.Remove($Name)
}

function New-FirewallMock {
    @{rules=@{ unrelated = [pscustomobject]@{ Name='unrelated' } }; creates=0; removals=0; worker=$null;
        failVerification=0; failCreation=0; failRemoval=0; baseReads=0; cancelBaseReads=0}
}

$interpreters = @('C:\offline\venv.exe', 'C:\offline\base.exe')
$mock = New-FirewallMock
Invoke-WithFirewall $interpreters {
    param($state, $rules)
    Assert-That ($rules.Count -eq 2 -and $mock.rules.Count -eq 3) 'Worker started without both verified rules.'
    $state.process = [pscustomobject]@{ HasExited=$false }
    $state.process | Add-Member ScriptMethod Kill { $this.HasExited = $true }
    $state.process | Add-Member ScriptMethod WaitForExit { param($Milliseconds) $this.HasExited }
    $state.process | Add-Member ScriptMethod Dispose {}
    $mock.worker = $state.process
}
Assert-That ($mock.removals -eq 2 -and $mock.rules.ContainsKey('unrelated') -and $mock.rules.Count -eq 1) 'Successful run left experiment rules behind.'
Write-Output 'PASS firewall cleanup after success and worker shutdown'

foreach ($scenario in 'failCreation', 'failVerification') {
    $mock = New-FirewallMock
    $mock[$scenario] = 2
    $expectedError = if ($scenario -eq 'failCreation') { 'Mock creation failed*' } else { 'Interpreter outbound block*' }
    Assert-Throws { Invoke-WithFirewall $interpreters { throw 'Work started before every firewall check passed.' } } $expectedError
    Assert-That ($mock.removals -eq 2 -and $mock.rules.Count -eq 1) 'Firewall setup failure left experiment rules behind.'
}
Write-Output 'PASS cleanup after partial firewall setup and failed verification'

$warningPreference = $WarningPreference
try {
    $WarningPreference = 'SilentlyContinue'
    $mock = New-FirewallMock
    $mock.cancelBaseReads = 1
    $enteredCapture = @{value=$false}
    Invoke-WithFirewall $interpreters { $enteredCapture.value = $true }
    Assert-That ($mock.baseReads -eq 2 -and $mock.creates -eq 2 -and $enteredCapture.value) 'CIM recovery did not recheck the same rule before capture.'
    Assert-That ($mock.removals -eq 2 -and $mock.rules.Count -eq 1) 'Recovered firewall check left experiment rules behind.'

    $mock = New-FirewallMock
    $mock.cancelBaseReads = 2
    Assert-Throws { Invoke-WithFirewall $interpreters { throw 'Capture started without both verified blocks.' } } 'Could not verify active firewall rule*Mock CIM query canceled*'
    Assert-That ($mock.baseReads -eq 2 -and $mock.creates -eq 2 -and $mock.removals -eq 2 -and $mock.rules.Count -eq 1) 'Persistent cancellation retried beyond the bound or left rules behind.'
} finally { $WarningPreference = $warningPreference }
Write-Output 'PASS local firewall query cancellation recovers once and fails closed if repeated'

$mock = New-FirewallMock
Assert-Throws { Invoke-WithFirewall $interpreters { throw [OperationCanceledException]::new('Simulated stop during capture.') } } '*Simulated stop*'
Assert-That ($mock.removals -eq 2 -and $mock.rules.Count -eq 1) 'Cancellation left experiment rules behind.'
$mock = New-FirewallMock
$mock.failRemoval = 1
$warningPreference = $WarningPreference
try {
    $WarningPreference = 'SilentlyContinue'
    Assert-Throws { Invoke-WithFirewall $interpreters {} } 'Experiment C firewall cleanup was incomplete*'
} finally { $WarningPreference = $warningPreference }
Assert-That ($mock.removals -eq 2 -and $mock.rules.Count -eq 2) 'Cleanup did not attempt both removals or detect the remaining rule.'
Assert-Throws { Invoke-WithFirewall $interpreters { throw 'Work started with stale firewall rules.' } } 'An earlier Experiment C launcher left firewall rules*'
Write-Output 'PASS cleanup after cancellation and reporting of failed removal'

$temporary = Join-Path ([IO.Path]::GetTempPath()) ('ExperimentC-Offline-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temporary | Out-Null
$gatePath = Join-Path $temporary 'request-gate'
$stopPath = Join-Path $temporary 'stop'
$gate = $null
try {
    $fakeClock = [pscustomobject]@{ Elapsed=[TimeSpan]::Zero }
    function Start-Sleep([int]$Milliseconds) {
        $fakeClock.Elapsed = $fakeClock.Elapsed.Add([TimeSpan]::FromMilliseconds($Milliseconds))
    }
    Wait-RequestInterval $stopPath $fakeClock
    Assert-That ($fakeClock.Elapsed.TotalSeconds -eq 60) 'The request interval did not enforce 60 seconds.'
    $pacing = @{waits=0; attempts=0}
    function Wait-RequestInterval([string]$StopPath) { $pacing.waits++ }
    $state = @{process=$null}
    $gate = [IO.File]::Open($gatePath, 'CreateNew', 'ReadWrite', 'None')
    Assert-Throws { $secondGate = [IO.File]::Open($gatePath, 'Open', 'ReadWrite', 'None'); $secondGate.Dispose() } '*being used by another process*'
    Invoke-PacedAttempt $gate $stopPath $state {
        Assert-That ((Get-GateState $gate) -eq 'in_flight') 'Attempt began before the in-flight state was saved.'
        $pacing.attempts++
    }
    $gate.Dispose()
    $gate = [IO.File]::Open($gatePath, 'Open', 'ReadWrite', 'None')
    Invoke-PacedAttempt $gate $stopPath $state { $pacing.attempts++ }
    Assert-That ($pacing.waits -eq 1 -and $pacing.attempts -eq 2) 'A reopened request gate bypassed pacing.'
    Set-GateState $gate 1
    Assert-Throws { Invoke-PacedAttempt $gate $stopPath $state { throw 'Unconfirmed worker allowed another attempt.' } } 'An earlier capture did not confirm shutdown*'
    Set-GateState $gate 2
    [IO.File]::WriteAllText($stopPath, '')
    Assert-Throws { Invoke-PacedAttempt $gate $stopPath $state { throw 'Cancellation allowed an attempt.' } } 'Experiment C stop requested*'
    Assert-That ((Get-GateState $gate) -eq 'idle') 'Cancellation unexpectedly changed the gate state.'
    Write-Output 'PASS 60-second pacing, restart gate, exclusive lock and stop-before-send'

    $target = [pscustomobject]@{target_id='offline-fixture'; url='http://fixture.invalid/'}
    $rows = @{}
    $attempt = '{"kind":"attempt","row":{"target_id":"offline-fixture","url":"http://fixture.invalid/","outcome":null,"attempted":true}}'
    $headers = '{"kind":"headers","row":{"target_id":"offline-fixture","url":"http://fixture.invalid/","outcome":null,"attempted":true,"http_status":200}}'
    $review = '{"kind":"review","row":{"target_id":"offline-fixture","url":"http://fixture.invalid/","outcome":"retrieved"}}'
    $result = '{"kind":"result","row":{"target_id":"offline-fixture","url":"http://fixture.invalid/","outcome":"retrieved","false_positives":1}}'
    $absentStop = Join-Path $temporary 'unused-stop'
    $process = @{StandardOutput=[IO.StringReader]::new((@($attempt, $headers) -join "`n"))}
    Assert-Throws { Receive-TargetMessages $target $absentStop $process $rows '' } 'Experiment C worker closed its control pipe*'
    Assert-That ($rows['offline-fixture'].http_status -eq 200 -and $rows['offline-fixture'].outcome -eq 'capture_interrupted') 'Interrupted capture lost header metadata.'
    $process = @{StandardOutput=[IO.StringReader]::new((@($attempt, $headers, $review, $result) -join "`n"))}
    Receive-TargetMessages $target $absentStop $process $rows ''
    Assert-That ($rows['offline-fixture'].false_positives -eq 1) 'Final reviewer metadata was not retained.'
    Write-Output 'PASS control messages and interrupted-capture metadata'

    $Action = 'Demo'
    $RunId = 'offline-rejected-demo'
    $projectRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
    $entry = Get-Content -LiteralPath (Join-Path $projectRoot '.venv/pyvenv.cfg') | Where-Object { $_ -match '^executable\s*=' }
    $basePython = (Resolve-Path -LiteralPath (($entry -split '=', 2)[1]).Trim()).Path
    $workerScript = Join-Path $PSScriptRoot 'experiment_c.py'
    $workerTarget = [pscustomobject]@{target_id='tor-project'}
    $workerRows = @{'tor-project'=[pscustomobject]@{outcome='not_started'; attempted=$false}}
    $workerPlan = @{manifest_sha256=('0' * 64); demo_sha256=('0' * 64)}
    Assert-Throws { Invoke-TargetWorker $workerTarget $workerPlan $absentStop $state $workerRows '' } 'Experiment C worker failed.*unchanged preflight manifest*'
    Assert-That ($null -eq $state.process -and $workerRows['tor-project'].outcome -eq 'worker_start_failed' `
        -and $workerRows['tor-project'].attempted -eq $false) 'Worker startup error lost its diagnostics, did not stop, or was recorded as a request.'
    Write-Output 'PASS real Python subprocess reports authorization preflight errors and exits without a request'

    $report = @{status='completed'; rows=@([pscustomobject]@{
        target_id='offline-fixture'; outcome='retrieved'; approved=$true; http_status=200;
        detection_categories=@{API_TOKEN=1}; detections=@(@{category='API_TOKEN'; label='sensitive'});
        validation_issues=@(); evidence=@(@{anchor_id='offline-anchor'; original='present'; protected='present'})
    })}
    Write-Results $temporary $report
    $json = Get-Content -LiteralPath (Join-Path $temporary 'results.json') -Raw | ConvertFrom-Json
    $csv = @(Import-Csv -LiteralPath (Join-Path $temporary 'results.csv'))
    Assert-That ($json.rows[0].http_status -eq 200 -and $csv[0].http_status -eq '200') 'Result formats did not agree on HTTP status.'
    Assert-That (($csv[0].detections | ConvertFrom-Json).label -eq 'sensitive') 'CSV lost the reviewer label.'
    Assert-That ($csv[0].validation_issues -eq '[]' -and !$csv[0].privacy_guard_ms) 'CSV confused zero issues and unavailable metrics.'
    Request-Stop $temporary | Out-Null
    Write-Output 'PASS metadata-only JSON and CSV export and completed-run stop'

    [IO.File]::Delete((Join-Path $temporary 'results.json'))
    [IO.File]::Delete((Join-Path $temporary 'results.csv'))
    $report = @{status='completed'; mode='robots'; rows=@([pscustomobject]@{
        target_id='offline-fixture'; outcome='robots_parsed'; http_status=200; robots_article_permitted=$true;
        applicable_rules=@(@{directive='disallow'; pattern='/assets/'})
    })}
    Write-Results $temporary $report
    $json = Get-Content -LiteralPath (Join-Path $temporary 'results.json') -Raw | ConvertFrom-Json
    Assert-That ($json.rows[0].applicable_rules[0].pattern -eq '/assets/') 'Robots results lost the policy directive.'
    Assert-That (!(Test-Path -LiteralPath (Join-Path $temporary 'results.csv'))) 'Robots checks wrote an article CSV.'
    Write-Output 'PASS robots-only JSON output'

    [IO.File]::Delete((Join-Path $temporary 'results.json'))
    $report = @{status='completed'; mode='demo'; rows=@([pscustomobject]@{
        target_id='tor-project'; outcome='retrieved'; http_status=200; detection_count=0; evidence_preserved=2
    })}
    Write-Results $temporary $report
    $json = Get-Content -LiteralPath (Join-Path $temporary 'results.json') -Raw | ConvertFrom-Json
    Assert-That ($json.mode -eq 'demo' -and $json.rows[0].evidence_preserved -eq 2) 'Demo metadata was not exported.'
    Assert-That (!(Test-Path -LiteralPath (Join-Path $temporary 'results.csv'))) 'The demo wrote an experiment CSV.'
    Request-Stop $temporary | Out-Null
    Write-Output 'PASS demonstration metadata and stop signal'
} finally {
    if ($null -ne $gate) { $gate.Dispose() }
    foreach ($name in 'request-gate', 'stop', 'results.json', 'results.csv', 'results.json.pending', 'results.csv.pending') {
        [IO.File]::Delete((Join-Path $temporary $name))
    }
    [IO.Directory]::Delete($temporary)
}
