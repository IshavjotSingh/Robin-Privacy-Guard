param(
    [ValidateSet('Step12', 'MessageCapture', 'PilotCoverage', 'PrivacyScoring', 'RobinIntegration', 'RobinIntegrationTests', 'FullRobinPair')]
    [string]$Suite = 'Step12'
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$provenance = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'step12.json') | ConvertFrom-Json
$commit = git -C (Join-Path $root 'robin') rev-parse HEAD
if ($LASTEXITCODE -ne 0 -or $commit -ne $provenance.robin_commit) { throw 'Robin commit does not match Step 12' }
$status = git -C (Join-Path $root 'robin') --no-optional-locks status --short
if ($LASTEXITCODE -ne 0 -or $status) { throw 'Step 12 requires a clean Robin checkout' }
$lock = (Get-FileHash -LiteralPath (Join-Path $root 'requirements-robin-lock.txt') -Algorithm SHA256).Hash
if ($lock -ne $provenance.dependency_lock_sha256) { throw 'Dependency lock hash does not match Step 12' }
$launcher = Join-Path $root '.venv\Scripts\python.exe'
$venvConfig = Get-Content -LiteralPath (Join-Path $root '.venv/pyvenv.cfg')
$baseEntry = @($venvConfig | Where-Object { $_ -match '^executable\s*=' })
if ($baseEntry.Count -ne 1) { throw 'Could not identify the base executable in pyvenv.cfg' }
$base = (Resolve-Path -LiteralPath (($baseEntry[0] -split '=', 2)[1].Trim())).Path
function Get-ProjectManifest {
    foreach ($name in 'README.md','requirements-robin-lock.txt','src','data','logs','reports','results','benchmark','robin') {
        $path = Join-Path $root $name
        if ($name -eq 'robin') {
            $files = Get-ChildItem -LiteralPath $path -Force | Where-Object { $_.Name -notin @('.git','.env') } | ForEach-Object {
                if ($_.PSIsContainer) { Get-ChildItem -LiteralPath $_.FullName -Recurse -Force -File }
                else { $_ }
            }
        } else { $files = Get-ChildItem -LiteralPath $path -Recurse -Force -File }
        $files | Where-Object { $_.Name -notlike '.env*' } | ForEach-Object {
            '{0}|{1}|{2}' -f $_.FullName,$_.Length,$_.LastWriteTimeUtc.Ticks
        }
    }
}
$before = @(Get-ProjectManifest | Sort-Object)
$names = @()
$exit = 1
$metadataJson = $null

function Invoke-OfflineWorker($entryPoint, $prefix, $stdinPrelude) {
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $launcher
    $info.Arguments = '-I -B -'
    $info.WorkingDirectory = Join-Path $root 'robin'
    $info.UseShellExecute = $false
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = [bool]$prefix
    $info.EnvironmentVariables.Clear()
    $info.EnvironmentVariables['SystemRoot'] = $env:SystemRoot
    $info.EnvironmentVariables['WINDIR'] = $env:WINDIR
    $info.EnvironmentVariables['PYTHON_DOTENV_DISABLED'] = '1'
    $info.EnvironmentVariables['ROBIN_CACHE_DIR'] = Join-Path $root '.step12-unused-model-cache'
    $process = [System.Diagnostics.Process]::Start($info)
    try {
        if ($stdinPrelude) {
            $preludeBytes = [Text.Encoding]::ASCII.GetBytes($stdinPrelude + "`n")
            $process.StandardInput.BaseStream.Write($preludeBytes, 0, $preludeBytes.Length)
        }
        foreach ($script in 'offline_bootstrap.py', $entryPoint) {
            $runnerBytes = [IO.File]::ReadAllBytes((Join-Path $PSScriptRoot $script))
            $process.StandardInput.BaseStream.Write($runnerBytes, 0, $runnerBytes.Length)
            $process.StandardInput.BaseStream.WriteByte(10)
        }
        $process.StandardInput.Close()
        $payload = $null
        if ($prefix) {
            $output = $process.StandardOutput.ReadToEnd()
            foreach ($line in ($output -split '\r?\n')) {
                if ($line.StartsWith($prefix)) {
                    if ($null -ne $payload) { throw 'Multiple offline worker payloads received' }
                    $payload = $line.Substring($prefix.Length)
                } elseif ($line) {
                    Write-Host $line
                }
            }
        }
        $process.WaitForExit()
        if ($prefix -and $process.ExitCode -eq 0 -and !$payload) { throw 'Offline worker payload is missing' }
        [pscustomobject]@{ ExitCode = $process.ExitCode; Payload = $payload }
    } finally {
        if (!$process.HasExited) { $process.Kill(); $process.WaitForExit() }
        $process.Dispose()
    }
}

try {
    foreach ($exe in $launcher,$base) {
        if (!(Test-Path -LiteralPath $exe -PathType Leaf)) { throw "Missing interpreter: $exe" }
        $name = 'RobinOffline-' + [guid]::NewGuid().ToString('N')
        $names += $name
        New-NetFirewallRule -Name $name -DisplayName $name -Direction Outbound -Action Block -Enabled True -Profile Any -Program $exe | Out-Null
        $rule = Get-NetFirewallRule -Name $name -PolicyStore ActiveStore
        $app = $rule | Get-NetFirewallApplicationFilter
        if ($rule.Enabled -ne 'True' -or $rule.Direction -ne 'Outbound' -or $rule.Action -ne 'Block' -or $rule.Profile -ne 'Any' -or $app.Program -ne $exe) { throw "Outbound block verification failed: $exe" }
    }
    if (@(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { $_.Enabled -ne 'True' -or $_.AllowLocalFirewallRules -ne 'True' }).Count) { throw 'Firewall profile verification failed' }
    if (@(Get-Service BFE,MpsSvc | Where-Object Status -ne Running).Count) { throw 'Firewall service verification failed' }
    Write-Output 'Verified active outbound blocks for virtual environment launcher and base interpreter'
    $worker = switch ($Suite) {
        'Step12' { Invoke-OfflineWorker 'run_step12.py' }
        'MessageCapture' { Invoke-OfflineWorker 'run_message_capture.py' }
        'RobinIntegrationTests' { Invoke-OfflineWorker 'run_robin_integration.py' $null 'integration_tests_only = True' }
        'PilotCoverage' { Invoke-OfflineWorker 'run_pilot_coverage.py' 'PILOT_COVERAGE_JSON ' }
        { $_ -in @('PrivacyScoring','RobinIntegration','FullRobinPair') } {
            if ($Suite -eq 'FullRobinPair') {
                $capture = Invoke-OfflineWorker 'run_full_robin_pair.py' 'FULL_ROBIN_PAIR_TRACE_JSON '
                $scorer = 'score_full_robin_pair.py'
                $prefix = 'FULL_ROBIN_PAIR_SCORE_JSON '
            } elseif ($Suite -eq 'RobinIntegration') {
                $capture = Invoke-OfflineWorker 'run_robin_integration.py' 'PILOT_INTEGRATION_TRACE_JSON '
                $scorer = 'score_robin_integration.py'
                $prefix = 'PILOT_INTEGRATION_SCORE_JSON '
            } else {
                $capture = Invoke-OfflineWorker 'run_pilot_coverage.py' 'PILOT_TRACE_JSON ' 'capture_for_scoring = True'
                $scorer = 'run_privacy_scoring.py'
                $prefix = 'PILOT_SCORING_JSON '
            }
            if ($capture.ExitCode -ne 0) {
                [pscustomobject]@{ ExitCode = $capture.ExitCode; Payload = $null }
            } else {
                $wire = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($capture.Payload))
                $capture = $null
                Invoke-OfflineWorker $scorer $prefix "score_wire_b64 = '$wire'"
                $wire = $null
            }
        }
    }
    $exit = $worker.ExitCode
    $metadataJson = $worker.Payload
} finally {
    foreach ($name in $names) {
        Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    }
    if (@($names | Where-Object { Get-NetFirewallRule -Name $_ -PolicyStore ActiveStore -ErrorAction SilentlyContinue }).Count) { throw 'Temporary outbound firewall rules remain' }
    Write-Output 'Temporary outbound firewall rules cleared'
    $after = @(Get-ProjectManifest | Sort-Object)
    $diff = @(Compare-Object -ReferenceObject $before -DifferenceObject $after)
    Write-Output "Project inventory metadata differences: $($diff.Count)"
    $diff | Format-Table -AutoSize
    $status = git -C (Join-Path $root 'robin') --no-optional-locks status --short
    if ($LASTEXITCODE -ne 0 -or $status -or $diff.Count) { throw 'Project inventory or Robin checkout changed during the run' }
}
if ($Suite -in @('PilotCoverage','PrivacyScoring','RobinIntegration','FullRobinPair') -and $exit -eq 0) {
    $report = $metadataJson | ConvertFrom-Json
    if ($report.run_kind -ne 'normal_investigations' -or
        ($Suite -in @('PilotCoverage','PrivacyScoring') -and $report.records.Count -ne 40)) {
        throw 'Unexpected pilot result payload'
    }
    if ($Suite -eq 'PilotCoverage') {
        if ($report.suite -ne 'full_pilot') { throw 'Unexpected pilot coverage payload' }
        $fileStem = 'pilot_boundary_coverage'
        $boundaryRows = $report.boundaries
    } elseif ($Suite -eq 'FullRobinPair') {
        if ($report.suite -ne 'full_pilot_paired_offline' -or $report.fixture_ids.Count -ne 40 -or
            $report.investigations.Count -ne 40 -or $report.boundaries.Count -ne 6) {
            throw 'Unexpected full pilot paired payload'
        }
        $fileStem = 'pilot_robin_paired_full'
        $boundaryRows = $report.metrics
    } elseif ($Suite -eq 'RobinIntegration') {
        if ($report.suite -ne 'five_investigation_offline_adapter' -or $report.ids.Count -ne 5) {
            throw 'Unexpected integration payload'
        }
        $fileStem = 'pilot_robin_integration_five'
        $boundaryRows = $report.paired
    } else {
        if ($report.suite -ne 'standard_robin_privacy_baseline') { throw 'Unexpected scoring payload' }
        $fileStem = 'pilot_standard_robin_baseline'
        $boundaryRows = foreach ($boundary in $report.boundaries) {
            $row = $boundary | Select-Object * -ExcludeProperty exposed_by_entity_type
            foreach ($category in $report.annotated_by_entity_type.PSObject.Properties.Name) {
                $row | Add-Member -NotePropertyName "exposed_$category" -NotePropertyValue ([int]$boundary.exposed_by_entity_type.$category)
            }
            $row
        }
    }
    # Publish metadata in the parent after isolation and the project inventory checks.
    $outputDir = Join-Path $root 'benchmark/results'
    [void][IO.Directory]::CreateDirectory($outputDir)
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $jsonPath = Join-Path $outputDir "$fileStem.json"
    $csvPath = Join-Path $outputDir "$fileStem.csv"
    $csv = $boundaryRows | ConvertTo-Csv -NoTypeInformation
    [IO.File]::WriteAllText($jsonPath, ($report | ConvertTo-Json -Depth 15) + [Environment]::NewLine, $utf8)
    [IO.File]::WriteAllLines($csvPath, [string[]]$csv, $utf8)
    Write-Output "Reports written to $jsonPath and $csvPath"
    if ($Suite -eq 'FullRobinPair') {
        foreach ($section in 'investigations','boundaries') {
            $sectionPath = Join-Path $outputDir ($fileStem + '_' + $section + '.csv')
            $lines = $report.$section | ConvertTo-Csv -NoTypeInformation
            [IO.File]::WriteAllLines($sectionPath, [string[]]$lines, $utf8)
            Write-Output "Report written to $sectionPath"
        }
    }
}
exit $exit
