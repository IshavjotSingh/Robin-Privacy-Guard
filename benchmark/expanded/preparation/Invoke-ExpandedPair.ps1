param(
    [ValidateSet('Preflight','Evaluate')]
    [string]$Mode = 'Preflight',
    [ValidateSet('development','validation','held_out')]
    [string]$Split = 'development',
    [ValidateSet('Step25','Step26')]
    [string]$Implementation = 'Step25'
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../../..')).Path
$python = Join-Path $root '.venv/Scripts/python.exe'
$freezeVerifier = Join-Path $root 'benchmark/expanded/freeze_protocol.py'
$heldOutFreeze = Join-Path $PSScriptRoot 'step27_freeze.json'
if ($Split -eq 'held_out') {
    if ($Mode -ne 'Evaluate' -or $Implementation -ne 'Step26' -or !(Test-Path -LiteralPath $heldOutFreeze -PathType Leaf)) {
        throw 'Held-out evaluation requires Step 27 approval and the frozen Step 26 implementation.'
    }
} elseif ($Mode -eq 'Evaluate' -and !(Test-Path -LiteralPath (Join-Path $PSScriptRoot 'expanded_pair_approval.json') -PathType Leaf)) {
    throw 'Expanded comparison requires separate recorded user approval.'
}

function Verify-Freeze {
    if ($Implementation -eq 'Step26') {
        $snapshot = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'step26_snapshot.json') | ConvertFrom-Json
        $baselinePath = Join-Path $root 'benchmark/expanded/protocol_freeze.json'
        if ((Get-FileHash -LiteralPath $baselinePath -Algorithm SHA256).Hash -ne $snapshot.baseline_freeze_sha256) {
            throw 'Step 25 protocol manifest hash mismatch.'
        }
        $baseline = Get-Content -Raw -LiteralPath $baselinePath | ConvertFrom-Json
        foreach ($entry in $baseline.sha256.PSObject.Properties) {
            $revision = $snapshot.implementation.PSObject.Properties[$entry.Name]
            $path = $entry.Name
            if ($revision) {
                $updated = $revision.Value
                if ((Get-FileHash -LiteralPath (Join-Path $root $path) -Algorithm SHA256).Hash -ne $updated.sha256) {
                    throw "Step 26 source hash mismatch: $path"
                }
                $path = $updated.step25_archive
            }
            if ((Get-FileHash -LiteralPath (Join-Path $root $path) -Algorithm SHA256).Hash -ne $entry.Value) {
                throw "Historical frozen artifact hash mismatch: $path"
            }
        }
        foreach ($entry in $snapshot.step25_reports.PSObject.Properties) {
            $path = Join-Path $PSScriptRoot ('reports/' + $entry.Name)
            if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $entry.Value) {
                throw "Step 25 report hash mismatch: $($entry.Name)"
            }
        }
        $commit = git -C (Join-Path $root 'robin') rev-parse HEAD
        if ($LASTEXITCODE -ne 0 -or $commit -ne $baseline.robin_commit) { throw 'Robin revision differs.' }
        $status = git -C (Join-Path $root 'robin') --no-optional-locks status --short
        if ($LASTEXITCODE -ne 0 -or $status) { throw 'Robin checkout is not clean.' }
        Write-Output 'Verified Step 26 source hashes, all 62 original frozen artifacts (including archives), Step 25 reports, and Robin commit.'
        if ($Split -eq 'held_out') {
            $custody = Get-Content -Raw -LiteralPath $heldOutFreeze | ConvertFrom-Json
            $snapshotPath = Join-Path $PSScriptRoot 'step26_snapshot.json'
            if ($custody.purpose -ne 'step27_final_held_out_offline' -or $custody.explicit_user_approval -ne $true -or
                $custody.approved_split -ne 'held_out' -or $custody.robin_commit -ne $commit -or
                $custody.step26_snapshot_sha256 -ne (Get-FileHash -LiteralPath $snapshotPath -Algorithm SHA256).Hash) {
                throw 'Step 27 custody record does not match the approved scope.'
            }
            foreach ($path in 'src/privacy_guard.py','src/robin_integration.py') {
                if ((Get-FileHash -LiteralPath (Join-Path $root $path) -Algorithm SHA256).Hash -ne $custody.implementation_sha256.$path) {
                    throw "Step 27 implementation hash mismatch: $path"
                }
            }
            $reports = Join-Path $PSScriptRoot 'reports/step26'
            $reportFiles = @(Get-ChildItem -LiteralPath $reports -File)
            if ($reportFiles.Count -eq 0 -or $reportFiles.Count -ne @($custody.step26_reports.PSObject.Properties).Count) {
                throw 'Step 26 report inventory mismatch.'
            }
            foreach ($file in $reportFiles) {
                if ((Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -ne $custody.step26_reports.($file.Name)) {
                    throw "Step 26 report hash mismatch: $($file.Name)"
                }
            }
            Write-Output 'Verified Step 27 custody record, implementation hashes, and previous Step 26 reports.'
        }
        return
    }
    & $python -I -B $freezeVerifier --verify
    if ($LASTEXITCODE -ne 0) { throw 'Protocol or frozen file verification failed.' }
}

function Invoke-ExpandedWorker($worker, $inputPayload) {
    # Keep stdin open for in-memory transfer. Never interpolate traces into commands.
    $entry = "from pathlib import Path; r = Path.cwd().parent; b = r / 'benchmark/offline_robin/offline_bootstrap.py'; exec(compile(b.read_bytes(), str(b), 'exec')); w = r / 'benchmark/expanded/preparation/pair_worker.py'; sys.path.insert(0, str(w.parent)); exec(compile(w.read_bytes(), str(w), 'exec'))"
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $python
    $info.Arguments = '-I -B -c "' + $entry + '"'
    $info.WorkingDirectory = Join-Path $root 'robin'
    $info.UseShellExecute = $false
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.EnvironmentVariables.Clear()
    $info.EnvironmentVariables['SystemRoot'] = $env:SystemRoot
    $info.EnvironmentVariables['WINDIR'] = $env:WINDIR
    $info.EnvironmentVariables['PYTHON_DOTENV_DISABLED'] = '1'
    $info.EnvironmentVariables['ROBIN_CACHE_DIR'] = Join-Path $root '.step12-unused-model-cache'
    $info.EnvironmentVariables['ROBIN_EXPANDED_WORKER'] = $worker
    $info.EnvironmentVariables['ROBIN_EXPANDED_SPLIT'] = $Split
    $info.EnvironmentVariables['ROBIN_EXPANDED_IMPLEMENTATION'] = $Implementation
    $process = [System.Diagnostics.Process]::Start($info)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if ($inputPayload) {
            $bytes = [Text.Encoding]::ASCII.GetBytes($inputPayload)
            $process.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
        }
        $process.StandardInput.Close()
        $process.WaitForExit()
        $err = $stderr.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 0) {
            $kind = [regex]::Match($err, '(?m)^([A-Z][A-Za-z0-9]+(?:Error|Exception))(?=:|$)')
            $location = [regex]::Matches($err, '(?m)^\s*File "[^"\r\n]*pair_worker\.py", line \d+') | Select-Object -Last 1
            throw "Expanded worker $worker failed ($($process.ExitCode), $($kind.Value), $location); raw diagnostics withheld."
        }
        $prefix = 'STEP24_PAYLOAD '
        $payloads = @($stdout.GetAwaiter().GetResult() -split '\r?\n' | Where-Object { $_.StartsWith($prefix) })
        if ($payloads.Count -ne 1) { throw "Unexpected $worker payload count." }
        return $payloads[0].Substring($prefix.Length)
    } finally {
        if (!$process.HasExited) { $process.Kill(); $process.WaitForExit() }
        $process.Dispose()
    }
}

function Write-EvaluationReports($report) {
    if ($report.split -ne $Split -or $report.fixture_count -ne @{development = 600; validation = 200; held_out = 200}[$Split]) {
        throw 'Unexpected scored split.'
    }
    $directory = Join-Path $PSScriptRoot 'reports'
    if ($Split -eq 'held_out') { $directory = Join-Path $directory 'step27' }
    elseif ($Implementation -eq 'Step26') { $directory = Join-Path $directory 'step26' }
    [void][IO.Directory]::CreateDirectory($directory)
    $stem = Join-Path $directory "expanded_$Split"
    $paths = ($stem + '.json'), ($stem + '.csv'), ($stem + '_categories.csv'), ($stem + '_boundaries.csv')
    if (@($paths | Where-Object { Test-Path -LiteralPath $_ }).Count) { throw 'Evaluation reports already exist.' }
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    function Get-ArmRows($arms, $category) {
        foreach ($name in 'standard','protected') {
            $value = $arms.$name
            [pscustomobject]@{
                split = $Split; category = $category; arm = $name; investigations = $value.records
                completed = [int]$value.statuses.ok; completion_rate = $value.completion_rate
                model_calls = $value.model_calls; outputs = $value.output_total; selected_sources = $value.selected_sources
                selected_irrelevant = $value.selected_irrelevant; withheld_fields = $value.withheld_fields
                blocked_calls = $value.blocked_calls; skipped_stage_events = $value.skipped_stage_events
                failed_stage_events = $value.failed_stage_events; confirmed_runtime_redactions = $value.confirmed_runtime_redactions
                boundary_exposures = $value.privacy.boundary_occurrence_exposures
                original_sensitive_exposed = $value.privacy.original_sensitive_occurrences_exposed_anywhere
                unique_entities_exposed = $value.privacy.unique_sensitive_entities_exposed_anywhere
                released_sensitive_occurrences = $value.released_sensitive_occurrences
                tp = $value.diagnostic_detection.tp; fp = $value.diagnostic_detection.fp; fn = $value.diagnostic_detection.fn
                precision = $value.diagnostic_detection.precision; recall = $value.diagnostic_detection.recall
                f1 = $value.diagnostic_detection.f1
            }
        }
    }
    $categories = foreach ($category in $report.categories) { Get-ArmRows $category.arms $category.category }
    $boundaryRows = foreach ($category in @([pscustomobject]@{category='all';boundaries=$report.boundaries}) + $report.categories) {
        foreach ($row in $category.boundaries) {
            $row | Select-Object @{Name='split'; Expression={$Split}}, @{Name='category'; Expression={$category.category}}, *
        }
    }
    [IO.File]::WriteAllText($paths[0], ($report | ConvertTo-Json -Depth 20) + [Environment]::NewLine, $utf8)
    [IO.File]::WriteAllLines($paths[1], [string[]](Get-ArmRows $report.arms 'all' | ConvertTo-Csv -NoTypeInformation), $utf8)
    [IO.File]::WriteAllLines($paths[2], [string[]]($categories | ConvertTo-Csv -NoTypeInformation), $utf8)
    [IO.File]::WriteAllLines($paths[3], [string[]]($boundaryRows | ConvertTo-Csv -NoTypeInformation), $utf8)
    Write-Output "Published split-specific metadata to $stem."
}

Verify-Freeze
$venvEntry = @(Get-Content -LiteralPath (Join-Path $root '.venv/pyvenv.cfg') | Where-Object { $_ -match '^executable\s*=' })
if ($venvEntry.Count -ne 1) { throw 'Base Python could not be identified.' }
$base = (Resolve-Path -LiteralPath (($venvEntry[0] -split '=',2)[1]).Trim()).Path
$rules = @()
try {
    foreach ($exe in $python,$base) {
        $name = 'RobinOffline-Step24-' + [guid]::NewGuid().ToString('N')
        $rules += $name
        New-NetFirewallRule -Name $name -DisplayName $name -Direction Outbound -Action Block -Enabled True -Profile Any -Program $exe | Out-Null
        $rule = Get-NetFirewallRule -Name $name -PolicyStore ActiveStore
        $app = $rule | Get-NetFirewallApplicationFilter
        if ($rule.Enabled -ne 'True' -or $rule.Direction -ne 'Outbound' -or $rule.Action -ne 'Block' -or
            $rule.Profile -ne 'Any' -or $app.Program -ne $exe) { throw 'Outbound block validation failed.' }
    }
    if (@(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object {
        $_.Enabled -ne 'True' -or $_.AllowLocalFirewallRules -ne 'True'
    }).Count) { throw 'Firewall profile validation failed.' }
    if (@(Get-Service BFE,MpsSvc | Where-Object Status -ne Running).Count) { throw 'Firewall service validation failed.' }
    Write-Output 'Verified interpreter-scoped outbound blocks.'
    if ($Mode -eq 'Preflight') {
        $capture = Invoke-ExpandedWorker 'preflight_capture'
        $scored = Invoke-ExpandedWorker 'preflight_score' $capture
    } else {
        $capture = Invoke-ExpandedWorker 'capture'
        $scored = Invoke-ExpandedWorker 'score' $capture
    }
    $capture = $null
} finally {
    foreach ($name in $rules) {
        Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    }
    if (@($rules | Where-Object { Get-NetFirewallRule -Name $_ -PolicyStore ActiveStore -ErrorAction SilentlyContinue }).Count) {
        throw 'Temporary firewall rule cleanup failed.'
    }
    Write-Output 'Temporary outbound blocks cleared.'
}
Verify-Freeze
$report = $scored | ConvertFrom-Json
if ($Mode -eq 'Preflight') {
    if ($report.mode -ne 'scratch_preflight' -or $report.result -ne 'passed') { throw 'Unexpected preflight result.' }
    $report.checks | ForEach-Object { Write-Output "PASS: $_" }
} else {
    $report | Add-Member -NotePropertyName implementation_version -NotePropertyValue $Implementation
    Write-EvaluationReports $report
}
