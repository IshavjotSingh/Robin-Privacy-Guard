param(
    [ValidateSet('Inspect', 'Run', 'Plot')]
    [string]$Action = 'Inspect',
    [string]$Archive = (Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Downloads/dizzy-datasets-main.zip'),
    [ValidatePattern('\A[a-zA-Z0-9][a-zA-Z0-9-]{0,47}\z')]
    [string]$RunId
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$worker = Join-Path $PSScriptRoot 'experiment_d.py'
$utf8 = [Text.UTF8Encoding]::new($false)

function Confirm-Freeze {
    $freeze = Get-Content -Raw -LiteralPath (Join-Path $root 'benchmark/expanded/preparation/step27_freeze.json') | ConvertFrom-Json
    foreach ($file in $freeze.implementation_sha256.PSObject.Properties) {
        if ((Get-FileHash -LiteralPath (Join-Path $root $file.Name) -Algorithm SHA256).Hash -ne $file.Value) {
            throw "Frozen source hash changed for $($file.Name)."
        }
    }
    $robin = Join-Path $root 'robin'
    $commit = git -C $robin rev-parse HEAD
    if ($LASTEXITCODE -ne 0 -or $commit -cne $freeze.robin_commit) { throw 'Pinned Robin commit mismatch.' }
    $status = git -C $robin --no-optional-locks status --short --untracked-files=all
    if ($LASTEXITCODE -ne 0 -or $status) { throw 'Robin checkout must be clean.' }
    $freeze
}

function Invoke-Worker {
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $python
    $info.Arguments = '-I -B "' + $worker + '" --archive "' + $archivePath + '" --action ' + $Action.ToLowerInvariant()
    $info.WorkingDirectory = $root
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.EnvironmentVariables.Clear()
    $info.EnvironmentVariables['SystemRoot'] = $env:SystemRoot
    $info.EnvironmentVariables['WINDIR'] = $env:WINDIR
    $info.EnvironmentVariables['PYTHON_DOTENV_DISABLED'] = '1'
    $info.EnvironmentVariables['ROBIN_CACHE_DIR'] = Join-Path $PSScriptRoot '.unused-model-cache'
    $process = [Diagnostics.Process]::Start($info)
    $payload = $null
    try {
        while ($null -ne ($line = $process.StandardOutput.ReadLine())) {
            if ($line.StartsWith('EXPERIMENT_D_AGGREGATE ')) {
                if ($null -ne $payload) { throw 'Experiment D emitted duplicate aggregate results.' }
                $payload = $line.Substring('EXPERIMENT_D_AGGREGATE '.Length)
            } elseif ($line) { Write-Host $line }
        }
        $process.WaitForExit()
        if ($process.ExitCode -ne 0 -or !$payload) { throw 'The offline worker failed before publishing aggregate results.' }
        $payload | ConvertFrom-Json
    } finally {
        if (!$process.HasExited) { $process.Kill(); $process.WaitForExit() }
        $process.Dispose()
    }
}

function Expand-Metrics([string]$Section, [string]$Prefix, $Object) {
    foreach ($property in $Object.PSObject.Properties) {
        $key = if ($Prefix) { "$Prefix.$($property.Name)" } else { $property.Name }
        if ($property.Value -is [pscustomobject]) {
            Expand-Metrics $Section $key $property.Value
        } elseif ($null -ne $property.Value) {
            [pscustomobject]@{ section=$Section; metric=$key; value=$property.Value }
        }
    }
}

function Save-Graph([string]$Path, [string]$Title, [string]$YTitle, [string[]]$Names, $SeriesData) {
    $chart = [System.Windows.Forms.DataVisualization.Charting.Chart]::new()
    try {
        $chart.Width = 1200
        $chart.Height = 640
        $chart.BackColor = [Drawing.Color]::White
        $ink = [Drawing.ColorTranslator]::FromHtml('#243344')
        $axis = $chart.ChartAreas.Add('main')
        $axis.AxisX.Interval = 1
        $axis.AxisX.MajorGrid.Enabled = $false
        $axis.AxisY.Minimum = 0
        $axis.AxisY.Title = $YTitle
        $axis.AxisY.TitleFont = [Drawing.Font]::new('Segoe UI', 14)
        $axis.AxisY.MajorGrid.LineColor = [Drawing.ColorTranslator]::FromHtml('#DDE4ED')
        foreach ($a in $axis.AxisX,$axis.AxisY) {
            $a.LabelStyle.Font = [Drawing.Font]::new('Segoe UI', 12)
            $a.LabelStyle.ForeColor = $ink
            $a.LineColor = $ink
        }
        $titleObject = $chart.Titles.Add($Title)
        $titleObject.Font = [Drawing.Font]::new('Segoe UI', 20, [Drawing.FontStyle]::Bold)
        $titleObject.ForeColor = $ink
        $palette = @([Drawing.ColorTranslator]::FromHtml('#3866A2'), [Drawing.ColorTranslator]::FromHtml('#238579'))
        $axisIndex = 0
        if ($SeriesData.Count -gt 1) {
            $legend = $chart.Legends.Add('series')
            $legend.Docking = 'Top'
            $legend.Alignment = 'Center'
            $legend.Font = [Drawing.Font]::new('Segoe UI', 12)
        }
        foreach ($label in $SeriesData.Keys) {
            $series = $chart.Series.Add($label)
            $series.ChartType = 'Column'
            $series.Color = $palette[$axisIndex]
            $series.IsValueShownAsLabel = $true
            $series.Font = [Drawing.Font]::new('Segoe UI', 12)
            $series.LabelForeColor = $ink
            $series.LabelFormat = if ($YTitle -eq 'Milliseconds') { '0.000' } else { 'N0' }
            for ($i = 0; $i -lt $Names.Count; $i++) {
                $point = $series.Points.AddXY([double]($i + 1), [double]$SeriesData[$label][$i])
                $series.Points[$point].AxisLabel = $Names[$i]
            }
            $axisIndex++
        }
        $stream = [IO.File]::Open($Path, 'CreateNew', 'Write', 'None')
        try { $chart.SaveImage($stream, [System.Windows.Forms.DataVisualization.Charting.ChartImageFormat]::Png) }
        finally { $stream.Dispose() }
    } finally { $chart.Dispose() }
}

function Publish-Graphs([string]$OutputPath, $Result) {
    Add-Type -AssemblyName System.Windows.Forms.DataVisualization
    $screen = $Result.dataset.screen_outcomes
    $screenPath = Join-Path $OutputPath 'metadata_screening.png'
    if (!(Test-Path -LiteralPath $screenPath)) {
        Save-Graph $screenPath "Screening the $($Result.dataset.non_illicit_other_candidates) eligible metadata candidates" 'Records' `
            @('No public route cue', 'Path shape rejected', 'Extension rejected', 'Unreviewed tokens', 'Passed') `
            ([ordered]@{ 'Screening outcome' = @($screen.no_public_route_cue, $screen.path_shape_rejected,
                $screen.extension_rejected, $screen.unreviewed_path_tokens, $screen.screen_passed) })
    }
    $time = $Result.full.timing
    $timingPath = Join-Path $OutputPath 'processing_time.png'
    if (!(Test-Path -LiteralPath $timingPath)) {
        Save-Graph $timingPath "Local processing time for $($Result.full.records) paired records" 'Milliseconds' `
            @('Median', '95th percentile') ([ordered]@{ Standard=@($time.standard.median_ms, $time.standard.p95_ms);
                Enhanced=@($time.enhanced.median_ms, $time.enhanced.p95_ms) })
    }
}

if ($Action -in @('Run', 'Plot') -and !$RunId) { throw 'Specify a RunId for the aggregate outputs.' }
$runs = Join-Path $PSScriptRoot 'runs'
if ($RunId) { $output = Join-Path $runs $RunId }
if ($Action -eq 'Plot') {
    foreach ($path in $runs,$output) {
        $directory = Get-Item -LiteralPath $path -Force
        if (!$directory.PSIsContainer -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Expected an ordinary Experiment D directory.'
        }
    }
    $stored = Get-Content -Raw -LiteralPath (Join-Path $output 'results.json') | ConvertFrom-Json
    if ($stored.experiment -cne 'D' -or !$stored.pilot.validation_passed -or !$stored.full.validation_passed) {
        throw 'The validated aggregate results are required before plotting.'
    }
    Publish-Graphs $output $stored
    Write-Output "Experiment D graphs available in $output."
    return
}

$archivePath = (Resolve-Path -LiteralPath $Archive).Path
$python = (Resolve-Path -LiteralPath (Join-Path $root '.venv/Scripts/python.exe')).Path
$freeze = Confirm-Freeze
try { $result = Invoke-Worker }
finally { [void](Confirm-Freeze) }

if ($Action -eq 'Inspect') {
    $result.dataset | ConvertTo-Json -Depth 8
    return
}

if (!$result.pilot.validation_passed -or !$result.full.validation_passed -or $result.pilot.records -ne 10) {
    throw 'The validated pilot and full evaluation results are required before publication.'
}
if (!(Test-Path -LiteralPath $runs)) { New-Item -ItemType Directory -Path $runs | Out-Null }
$directory = Get-Item -LiteralPath $runs -Force
if (!$directory.PSIsContainer -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Expected an ordinary Experiment D runs directory.'
}
New-Item -ItemType Directory -Path $output | Out-Null
$result | Add-Member -NotePropertyName provenance -NotePropertyValue @{
    robin_commit=$freeze.robin_commit; guard_sha256=$freeze.implementation_sha256.'src/privacy_guard.py'
    adapter_sha256=$freeze.implementation_sha256.'src/robin_integration.py'
}
[IO.File]::WriteAllText((Join-Path $output 'results.json'), (($result | ConvertTo-Json -Depth 12) + "`n"), $utf8)
$rows = foreach ($section in 'dataset', 'sampling', 'pilot', 'full', 'isolation') {
    Expand-Metrics $section '' $result.$section
}
[IO.File]::WriteAllLines((Join-Path $output 'metrics.csv'), [string[]]@($rows | ConvertTo-Csv -NoTypeInformation), $utf8)

Publish-Graphs $output $result
Write-Output "Experiment D aggregate outputs written to $output."
