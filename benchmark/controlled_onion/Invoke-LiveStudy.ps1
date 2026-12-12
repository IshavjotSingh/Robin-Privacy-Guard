# Approved Step 35 only. A one-shot permit prevents replay of the study.
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$run = Join-Path $PSScriptRoot 'run'
$python = Join-Path $root '.venv/Scripts/python.exe'
$scorer = Join-Path $PSScriptRoot 'score_live_study.py'
$launcher = Join-Path $root 'benchmark/live_robin/Invoke-ControlledTor.ps1'
$statusPath = Join-Path $run 'hosting-status.json'
$hostStatus = Get-Content -Raw -LiteralPath $statusPath | ConvertFrom-Json
if ($hostStatus.status -ne 'bootstrapped') { throw 'The approved controlled service is unavailable.' }
$studyError = $null
$first = $null
$prepared = $false
$utf8 = New-Object Text.UTF8Encoding($false)

try {
    & $python -I -B $scorer --prepare
    if ($LASTEXITCODE -ne 0) { throw 'Scope or fixture validation failed before the study.' }
    $prepared = $true
    foreach ($round in 1..3) {
        $target = ''
        if ($round -gt 1) {
            $at = $first.AddMinutes(30 * ($round - 1))
            $target = $at.ToString('o')
            Write-Output "Round $round scheduled for $target UTC. Waiting with the hosting supervisor active."
            while (($remaining = ($at - [DateTimeOffset]::UtcNow).TotalSeconds) -gt 18) {
                $current = Get-Content -Raw -LiteralPath $statusPath | ConvertFrom-Json
                if ($current.status -ne 'bootstrapped') { throw 'The hosting supervisor stopped between rounds.' }
                Start-Sleep -Milliseconds ([int](1000 * [Math]::Min(30, $remaining - 18)))
            }
        }

        $marker = [IO.File]::Open((Join-Path $run "step35-R$round.started"), 'CreateNew','Write','None')
        $marker.Dispose()
        $traces = [Collections.Generic.List[string]]::new()
        $verified = $false
        $cleared = $false
        $workerError = $false
        Write-Output "Round $round starting controlled transport worker."
        try {
            & $launcher -Mode Study -StudyRound $round -StudyStartUtc $target | ForEach-Object {
                foreach ($line in ($_ -split '\r?\n')) {
                    if ($line.StartsWith('STEP35_CAPTURE ')) { $traces.Add($line.Substring(15)) }
                    elseif ($line -eq 'Verified 2 active interpreter-scoped outbound blocks.') { $verified = $true }
                    elseif ($line -eq 'Temporary outbound firewall blocks cleared.') { $cleared = $true }
                }
            }
        } catch {
            $workerError = $true
        }
        $failed = $workerError -or !$verified -or !$cleared
        $errorField = if ($failed) { '"transport_or_firewall_failure"' } else { 'null' }
        $payload = '{"round":"R' + $round + '","launcher_error":' + $errorField + ',"captures":[' + ($traces -join ',') + ']}'
        $payload | & $python -I -B $scorer --score
        $payload = $null
        $traces.Clear()
        if ($LASTEXITCODE -ne 0) { throw 'Independent scorer failed.' }
        $scored = Get-Content -Raw -LiteralPath (Join-Path $run "step35-R$round.json") | ConvertFrom-Json
        $rows = @($scored.rows)
        $http = @($rows | Where-Object { $null -ne $_.http_status } | ForEach-Object { $_.http_status })
        Write-Output "Round $round scored $($rows.Count) slots. HTTP statuses: $($http -join ', ')."
        if ($failed -or $rows.Count -ne 5 -or @($rows | Where-Object stop_reason).Count) {
            throw "Round $round stopped before all safety checks and slots completed."
        }
        if ($round -eq 1) {
            if (!$rows[0].started_at_utc) { throw 'First request did not start.' }
            $first = [DateTimeOffset]::Parse($rows[0].started_at_utc)
        }
    }
} catch {
    $studyError = $_.Exception.Message
    Write-Output "Study stopped: $studyError"
} finally {
    [IO.File]::WriteAllText((Join-Path $run 'stop'), 'Step 35 finished or stopped.', $utf8)
    $supervisor = Get-Process -Id $hostStatus.supervisor_pid -ErrorAction SilentlyContinue
    if ($supervisor) { [void]$supervisor.WaitForExit(20000) }
    $hostingRunning = [bool](Get-Process -Id $hostStatus.hosting_tor_pid -ErrorAction SilentlyContinue)
    $originListening = @(Get-NetTCPConnection -State Listen -LocalPort 8765 -ErrorAction SilentlyContinue).Count -ne 0
    $clientListening = @(Get-NetTCPConnection -State Listen -LocalPort 9150 -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalAddress -eq '127.0.0.1' -and $_.OwningProcess -eq $hostStatus.client_tor_pid }).Count -eq 1
    $shutdown = [ordered]@{
        hosting_tor_stopped = !$hostingRunning; fixture_listener_closed = !$originListening
        client_tor_untouched_and_listening = $clientListening; proton_tunnel_up = (Get-NetAdapter -Name ProTUN).Status -eq 'Up'
        study_error = $studyError
    }
    [IO.File]::WriteAllText((Join-Path $run 'step35-shutdown.json'), ($shutdown | ConvertTo-Json) + [Environment]::NewLine, $utf8)
    Write-Output ($shutdown | ConvertTo-Json -Compress)
}

if ($prepared) {
    & $python -I -B $scorer --publish
    if ($LASTEXITCODE -ne 0) { throw 'Local metadata report publication failed.' }
}
if ($studyError -or !$shutdown.hosting_tor_stopped -or !$shutdown.fixture_listener_closed) {
    throw 'Step 35 finished with an incomplete study or shutdown.'
}
