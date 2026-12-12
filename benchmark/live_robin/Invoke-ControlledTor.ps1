param(
    [ValidateSet('Verify','Connect','Study')]
    [string]$Mode = 'Verify',
    [ValidateRange(1,3)]
    [int]$StudyRound = 1,
    [string]$StudyStartUtc = ''
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$python = (Resolve-Path -LiteralPath (Join-Path $root '.venv/Scripts/python.exe')).Path
$baseEntry = @(Get-Content -LiteralPath (Join-Path $root '.venv/pyvenv.cfg') | Where-Object { $_ -match '^executable\s*=' })
if ($baseEntry.Count -ne 1) { throw 'Expected one base interpreter in pyvenv.cfg.' }
$base = (Resolve-Path -LiteralPath (($baseEntry[0] -split '=',2)[1]).Trim()).Path
$settings = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'runtime.json') | ConvertFrom-Json
if ($Mode -eq 'Connect' -and ($settings.publisher_listing_verified -ne $true -or
    !$settings.approved_endpoint -or $settings.approved_endpoint -cne $settings.proposed_endpoint)) {
    throw 'Connectivity requests require publisher verification and explicit approval of the exact endpoint.'
}

function Confirm-Freeze {
    $frozen = Get-Content -Raw -LiteralPath (Join-Path $root 'benchmark/expanded/preparation/step27_freeze.json') | ConvertFrom-Json
    foreach ($file in $frozen.implementation_sha256.PSObject.Properties) {
        if ((Get-FileHash -LiteralPath (Join-Path $root $file.Name) -Algorithm SHA256).Hash -ne $file.Value) {
            throw "Frozen file hash changed: $($file.Name)"
        }
    }
    $commit = git -C (Join-Path $root 'robin') rev-parse HEAD
    if ($LASTEXITCODE -ne 0 -or $commit -ne $frozen.robin_commit) { throw 'Pinned Robin commit mismatch.' }
    $status = git -C (Join-Path $root 'robin') --no-optional-locks status --short
    if ($LASTEXITCODE -ne 0 -or $status) { throw 'Robin checkout is not clean.' }
}

Confirm-Freeze
$listeners = @(Get-NetTCPConnection -State Listen -LocalPort 9150 -ErrorAction SilentlyContinue |
    Where-Object LocalAddress -eq '127.0.0.1')
if ($listeners.Count -ne 1 -or (Get-Process -Id $listeners[0].OwningProcess).ProcessName -ne 'tor') {
    throw 'Expected the Tor process to own the loopback listener at 127.0.0.1:9150.'
}
$rules = @()
$worker = $null
try {
    foreach ($exe in @($python, $base) | Select-Object -Unique) {
        $name = 'RobinStep29-' + [guid]::NewGuid().ToString('N')
        $rules += $name
        New-NetFirewallRule -Name $name -DisplayName $name -Direction Outbound -Action Block -Enabled True -Profile Any -Program $exe | Out-Null
        $rule = Get-NetFirewallRule -Name $name -PolicyStore ActiveStore
        $app = $rule | Get-NetFirewallApplicationFilter
        $address = $rule | Get-NetFirewallAddressFilter
        $port = $rule | Get-NetFirewallPortFilter
        if ($rule.Enabled -ne 'True' -or $rule.Direction -ne 'Outbound' -or $rule.Action -ne 'Block' -or
            $rule.Profile -ne 'Any' -or $app.Program -ne $exe -or
            ($address.RemoteAddress -join ',') -ne 'Any' -or ($address.LocalAddress -join ',') -ne 'Any' -or
            $port.Protocol -ne 'Any' -or $port.LocalPort -ne 'Any' -or $port.RemotePort -ne 'Any') {
            throw 'Interpreter outbound block did not match the expected active policy.'
        }
    }
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    if ($profiles.Count -ne 3 -or @($profiles | Where-Object {
        $_.Enabled -ne 'True' -or $_.AllowLocalFirewallRules -ne 'True'
    }).Count -or @(Get-Service BFE,MpsSvc | Where-Object Status -ne Running).Count) {
        throw 'Firewall profiles or services could not be verified.'
    }
    Write-Output "Verified $($rules.Count) active interpreter-scoped outbound blocks."

    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $python
    $info.Arguments = '-I -B "' + (Join-Path $PSScriptRoot 'controlled_tor.py') + '"'
    $info.WorkingDirectory = $root
    $info.UseShellExecute = $false
    $info.EnvironmentVariables.Clear()
    $info.EnvironmentVariables['SystemRoot'] = $env:SystemRoot
    $info.EnvironmentVariables['WINDIR'] = $env:WINDIR
    $info.EnvironmentVariables['PYTHON_DOTENV_DISABLED'] = '1'
    $info.EnvironmentVariables['ROBIN_TOR_MODE'] = $Mode
    if ($Mode -eq 'Study') {
        $info.EnvironmentVariables['ROBIN_STUDY_ROUND'] = [string]$StudyRound
        $info.EnvironmentVariables['ROBIN_STUDY_START_UTC'] = $StudyStartUtc
        $info.RedirectStandardOutput = $true
    }
    $worker = [System.Diagnostics.Process]::Start($info)
    if ($Mode -eq 'Study') {
        $out = $worker.StandardOutput.ReadToEndAsync()
        if (!$worker.WaitForExit(360000)) { $worker.Kill(); $worker.WaitForExit() }
        $out.GetAwaiter().GetResult() | Write-Output
    } elseif (!$worker.WaitForExit(60000)) {
        throw 'Controlled Tor worker exceeded its 60-second limit.'
    }
    if ($worker.ExitCode -ne 0) { throw "Controlled Tor worker exited with code $($worker.ExitCode)." }
} finally {
    if ($worker) {
        if (!$worker.HasExited) { $worker.Kill(); $worker.WaitForExit() }
        $worker.Dispose()
    }
    foreach ($name in $rules) {
        Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    }
    if (@($rules | Where-Object { Get-NetFirewallRule -Name $_ -PolicyStore ActiveStore -ErrorAction SilentlyContinue }).Count) {
        throw 'Temporary outbound firewall rules remain.'
    }
    Write-Output 'Temporary outbound firewall blocks cleared.'
    Confirm-Freeze
}
