param(
    [ValidateSet('Validate', 'Start', 'Run', 'Stop')]
    [string]$Action = 'Validate',
    [ValidatePattern('\A[a-zA-Z0-9][a-zA-Z0-9-]{0,47}\z')]
    [string]$RunId
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$torExe = 'D:\Tor Browser\Browser\TorBrowser\Tor\tor.exe'
$workerScript = Join-Path $PSScriptRoot 'live_demo.py'
$runtimeRoot = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'DarkWebPrivacyProject-LiveDemo'
$userSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$utf8 = [Text.UTF8Encoding]::new($false)

function Confirm-Freeze {
    $record = Get-Content -Raw -LiteralPath (Join-Path $root 'benchmark/expanded/preparation/step27_freeze.json') | ConvertFrom-Json
    foreach ($file in $record.implementation_sha256.PSObject.Properties) {
        if ((Get-FileHash -LiteralPath (Join-Path $root $file.Name) -Algorithm SHA256).Hash -ne $file.Value) {
            throw "Frozen file hash changed for $($file.Name)."
        }
    }
    $robin = Join-Path $root 'robin'
    $commit = git -C $robin rev-parse HEAD
    if ($LASTEXITCODE -ne 0 -or $commit -cne $record.robin_commit) { throw 'Pinned Robin commit mismatch.' }
    $status = git -C $robin --no-optional-locks status --short --untracked-files=all
    if ($LASTEXITCODE -ne 0 -or $status) { throw 'Robin checkout must be clean.' }
    # Compare the imported transport with the pinned blob after Git's checkout normalization.
    $blob = git -C $robin rev-parse HEAD:scrape.py
    if ($LASTEXITCODE -ne 0) { throw 'Could not read the pinned Robin scrape.py blob ID.' }
    $actual = git -C $robin hash-object scrape.py
    if ($LASTEXITCODE -ne 0 -or $actual -cne $blob) { throw 'Robin scrape.py differs from the pinned blob.' }
}

function Confirm-PlainDirectory([string]$Path) {
    $item = Get-Item -Force -LiteralPath $Path
    if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Expected an ordinary directory at $Path."
    }
}

function Confirm-PrivateDirectory([string]$Path, [switch]$PrivateRoot) {
    Confirm-PlainDirectory $Path
    $acl = Get-Acl -LiteralPath $Path
    $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    $inheritance = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    if (($PrivateRoot -and (!$acl.AreAccessRulesProtected -or
            $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $userSid.Value)) -or
        $rules.Count -ne 2 -or @($rules | Where-Object {
            $_.IdentityReference.Value -notin @($userSid.Value, $systemSid.Value) -or
            $_.AccessControlType -ne 'Allow' -or $_.FileSystemRights -ne 'FullControl' -or
            $_.InheritanceFlags -ne $inheritance -or $_.PropagationFlags -ne 'None'
        }).Count -or @($rules.IdentityReference.Value | Select-Object -Unique).Count -ne 2) {
        throw "Private ACL verification failed for $Path."
    }
}

function New-PrivateDirectory([string]$Path) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($userSid)
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in $userSid, $systemSid) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    # Creating a fresh directory first fails if this ID is already taken. It is empty until the ACL is set.
    New-Item -ItemType Directory -Path $Path | Out-Null
    Set-Acl -LiteralPath $Path -AclObject $acl
    Confirm-PrivateDirectory $Path -PrivateRoot
}

function Write-Json([string]$Path, $Value) {
    $pending = "$Path.pending"
    [IO.File]::WriteAllText($pending, ($Value | ConvertTo-Json -Compress), $utf8)
    [IO.File]::Move($pending, $Path)
}

function Write-TorConfig([string]$Path) {
    $torHome = (Split-Path -Parent $torExe).Replace('\', '\\')
    $dir = $Path.Replace('\', '\\')
    $config = Join-Path $Path 'torrc'
    [IO.File]::WriteAllLines($config, @(
        'DisableNetwork 1', 'ClientOnly 1', 'SocksPort 0', 'ControlPort 0',
        "GeoIPFile `"$torHome\\geoip`"", "GeoIPv6File `"$torHome\\geoip6`"",
        "DataDirectory `"$dir\\tor-data`"", "HiddenServiceDir `"$dir\\private-service`"",
        'HiddenServiceVersion 3', 'HiddenServicePort 80 127.0.0.1:8765'
    ), $utf8)
    $config
}

function Test-TorConfig([string]$Config) {
    & $torExe --verify-config -f $Config
    if ($LASTEXITCODE -ne 0) { throw 'Tor rejected the disabled demo configuration.' }
}

function Get-ProcessStamp($Process) {
    [string]$Process.StartTime.ToUniversalTime().Ticks
}

function Confirm-Process([int]$ProcessId, [string]$Stamp, [string]$Executable) {
    $process = Get-Process -Id $ProcessId
    if ((Get-ProcessStamp $process) -ne $Stamp -or ($Executable -and $process.Path -ne $Executable)) {
        throw 'A demo process identity changed.'
    }
}

function Confirm-Client($Listeners) {
    if ((Get-NetAdapter -Name ProTUN).Status -ne 'Up') { throw 'Proton tunnel ProTUN is down.' }
    $proxy = @($Listeners | Where-Object LocalPort -eq 9150)
    if ($proxy.Count -ne 1 -or $proxy[0].LocalAddress -ne '127.0.0.1') {
        throw 'Expected a single Tor Browser SOCKS listener on IPv4 loopback.'
    }
    $torClient = Get-Process -Id $proxy[0].OwningProcess
    if ($torClient.Path -ne $torExe) { throw 'Tor Browser must own the SOCKS listener.' }
    $torClient
}

function Confirm-Origin($Listeners, [int]$ProcessId) {
    $origin = @($Listeners | Where-Object LocalPort -eq 8765)
    if ($origin.Count -ne 1 -or $origin[0].LocalAddress -ne '127.0.0.1' -or $origin[0].OwningProcess -ne $ProcessId) {
        throw 'The fixture process must own the single loopback listener on port 8765.'
    }
}

function Confirm-Topology($State) {
    $listeners = @(Get-NetTCPConnection -State Listen)
    $torClient = Confirm-Client $listeners
    if ($torClient.Id -ne $State.client_pid -or (Get-ProcessStamp $torClient) -ne $State.client_started) {
        throw 'The Tor Browser client changed.'
    }
    Confirm-Process $State.supervisor_pid $State.supervisor_started ''
    Confirm-Process $State.origin_pid $State.origin_started $basePython
    Confirm-Process $State.hosting_pid $State.hosting_started $torExe
    Confirm-Origin $listeners $State.origin_pid
    if (@($listeners | Where-Object OwningProcess -eq $State.hosting_pid).Count) {
        throw 'Hosting Tor opened an unexpected TCP listener.'
    }
}

function Stop-OwnedProcess($Process) {
    if ($null -eq $Process) { return $true }
    try {
        if (!$Process.HasExited) { $Process.Kill() }
        return $Process.WaitForExit(10000)
    } catch {
        Write-Warning $_.Exception.Message
        return $false
    } finally {
        $Process.Dispose()
    }
}

function Start-Hosting {
    Confirm-Freeze
    $listeners = @(Get-NetTCPConnection -State Listen)
    $torClient = Confirm-Client $listeners
    if (@($listeners | Where-Object LocalPort -eq 8765).Count) { throw 'Port 8765 is already in use.' }
    $pinnedHash = & $basePython -I -S -B $workerScript --fixture-hash
    if ($LASTEXITCODE -ne 0 -or $pinnedHash -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Fixture verification failed.' }

    New-PrivateDirectory $run
    $origin = $hosting = $null
    $failure = $null
    try {
        foreach ($name in 'private-service', 'tor-data') {
            $dir = Join-Path $run $name
            New-Item -ItemType Directory -Path $dir | Out-Null
            Confirm-PrivateDirectory $dir
        }
        $config = Write-TorConfig $run
        Test-TorConfig $config
        if (Test-Path -LiteralPath $stopPath) { return }
        $fixtureScript = Join-Path $root 'benchmark/controlled_onion/serve_fixtures.py'
        $origin = Start-Process -FilePath $basePython -ArgumentList ('-I -S -B "' + $fixtureScript + '" --serve') `
            -WorkingDirectory $run -WindowStyle Hidden -PassThru
        $deadline = [DateTime]::UtcNow.AddSeconds(10)
        do {
            if (Test-Path -LiteralPath $stopPath) { return }
            if ($origin.HasExited -or [DateTime]::UtcNow -gt $deadline) { throw 'Fixture listener did not start.' }
            $listeners = @(Get-NetTCPConnection -State Listen)
            if (@($listeners | Where-Object LocalPort -eq 8765).Count) { break }
            Start-Sleep -Milliseconds 200
        } while ($true)
        Confirm-Origin $listeners $origin.Id
        $request = [Net.HttpWebRequest]::Create('http://127.0.0.1:8765/mixed/')
        $request.Proxy = $null
        $request.AllowAutoRedirect = $false
        $request.Timeout = $request.ReadWriteTimeout = 3000
        $response = $request.GetResponse()
        try {
            if ([int]$response.StatusCode -ne 200 -or
                (Get-FileHash -InputStream $response.GetResponseStream() -Algorithm SHA256).Hash -ne $pinnedHash) {
                throw 'Loopback response did not match the verified mixed fixture.'
            }
        } finally { $response.Dispose() }

        $listeners = @(Get-NetTCPConnection -State Listen)
        if ((Confirm-Client $listeners).Id -ne $torClient.Id) { throw 'Tor Browser changed during startup.' }
        Confirm-Origin $listeners $origin.Id
        if (Test-Path -LiteralPath $stopPath) { return }
        $log = Join-Path $run 'tor.log'
        $hosting = Start-Process -FilePath $torExe -ArgumentList ('-f "' + $config + '" --DisableNetwork 0') `
            -WorkingDirectory $run -WindowStyle Hidden -PassThru -RedirectStandardOutput $log `
            -RedirectStandardError (Join-Path $run 'tor-errors.log')
        $state = [ordered]@{
            supervisor_pid = $PID; supervisor_started = Get-ProcessStamp (Get-Process -Id $PID)
            hosting_pid = $hosting.Id; hosting_started = Get-ProcessStamp $hosting
            origin_pid = $origin.Id; origin_started = Get-ProcessStamp $origin
            client_pid = $torClient.Id; client_started = Get-ProcessStamp $torClient
        }
        $hostnameFile = Join-Path $run 'private-service/hostname'
        $deadline = [DateTime]::UtcNow.AddMinutes(4)
        Write-Output "Waiting for Tor bootstrap for demo $RunId."
        while (!(Test-Path -LiteralPath $stopPath)) {
            Confirm-Topology $state
            if (!$state.Contains('approved_url')) {
                if ([DateTime]::UtcNow -gt $deadline) { throw 'Hosting Tor did not bootstrap within four minutes.' }
                if ((Test-Path -LiteralPath $hostnameFile -PathType Leaf) -and
                    (Select-String -LiteralPath $log -Pattern 'Bootstrapped 100%' -Quiet)) {
                    Confirm-PrivateDirectory (Split-Path -Parent $hostnameFile)
                    $hostname = (Get-Content -Raw -LiteralPath $hostnameFile).Trim()
                    if ($hostname -cnotmatch '\A[a-z2-7]{56}\.onion\z') { throw 'Tor generated an unexpected hostname.' }
                    $state.approved_url = "http://$hostname/mixed/"
                    Write-Json $readyPath $state
                    Write-Output "Demo $RunId is ready. Run the retrieval in the second PowerShell window."
                }
            }
            Start-Sleep -Milliseconds 750
        }
    } catch {
        $failure = $_.Exception.Message
        throw
    } finally {
        $hostingStopped = Stop-OwnedProcess $hosting
        $originStopped = Stop-OwnedProcess $origin
        Write-Json $shutdownPath @{ hosting_stopped = $hostingStopped; fixture_stopped = $originStopped; failure = $failure }
        if (!$hostingStopped -or !$originStopped) { throw 'Demo process shutdown could not be verified.' }
        Write-Output "Hosting Tor and the fixture server stopped for $RunId."
    }
}

function Confirm-FirewallProfiles {
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
    if ($profiles.Count -ne 3 -or @($profiles | Where-Object {
        $_.Enabled -ne 'True' -or $_.AllowLocalFirewallRules -ne 'True'
    }).Count -or @(Get-Service BFE,MpsSvc | Where-Object Status -ne Running).Count) {
        throw 'Firewall profiles or services could not be verified.'
    }
}

function Invoke-Retrieval {
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run requires an elevated PowerShell window for temporary interpreter firewall blocks.'
    }
    $lock = [IO.File]::Open($requestLock, 'OpenOrCreate', 'ReadWrite', 'None')
    $rules = @()
    $worker = $null
    try {
        if ((Test-Path -LiteralPath $stopPath) -or (Test-Path -LiteralPath $shutdownPath)) { throw 'Demo is stopping or stopped.' }
        if (!(Test-Path -LiteralPath $readyPath)) { throw 'Wait for the hosting window to report that the demo is ready.' }
        $state = Get-Content -Raw -LiteralPath $readyPath | ConvertFrom-Json
        Confirm-Freeze
        Confirm-Topology $state
        Confirm-FirewallProfiles
        foreach ($exe in @($venvPython, $basePython) | Select-Object -Unique) {
            $name = 'RobinLiveDemo-' + [guid]::NewGuid().ToString('N')
            $rules += $name
            New-NetFirewallRule -Name $name -DisplayName $name -Direction Outbound -Action Block `
                -Enabled True -Profile Any -Program $exe | Out-Null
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
        Confirm-Topology $state

        $info = [Diagnostics.ProcessStartInfo]::new()
        $info.FileName = $basePython
        $info.Arguments = '-I -S -B "' + $workerScript + '" --live "' + $run + '"'
        $info.WorkingDirectory = $root
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        $info.EnvironmentVariables.Clear()
        $info.EnvironmentVariables['SystemRoot'] = $env:SystemRoot
        $info.EnvironmentVariables['WINDIR'] = $env:WINDIR
        $info.EnvironmentVariables['PYTHON_DOTENV_DISABLED'] = '1'
        $worker = [Diagnostics.Process]::Start($info)
        $output = $worker.StandardOutput.ReadToEndAsync()
        $errors = $worker.StandardError.ReadToEndAsync()
        $deadline = [DateTime]::UtcNow.AddSeconds(60)
        while (!$worker.WaitForExit(250)) {
            if ((Test-Path -LiteralPath $stopPath) -or (Test-Path -LiteralPath $shutdownPath)) { throw 'Demo stopped during retrieval.' }
            if ([DateTime]::UtcNow -gt $deadline) { throw 'Retrieval reached its 60-second limit.' }
        }
        $output.GetAwaiter().GetResult().TrimEnd() | Write-Output
        $workerErrors = $errors.GetAwaiter().GetResult().TrimEnd()
        if ($workerErrors) { Write-Output $workerErrors }
        if ($worker.ExitCode -ne 0) { throw "Retrieval worker exited with code $($worker.ExitCode)." }
    } finally {
        try {
            if (!(Stop-OwnedProcess $worker)) { throw 'The worker must stop before its outbound firewall blocks can be removed.' }
            $cleanupErrors = @()
            foreach ($name in $rules) {
                Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule `
                    -ErrorAction SilentlyContinue -ErrorVariable +cleanupErrors
            }
            if ($cleanupErrors.Count -or @($rules | Where-Object {
                Get-NetFirewallRule -Name $_ -PolicyStore ActiveStore -ErrorAction SilentlyContinue
            }).Count) { throw "Firewall cleanup failed. Demo rule names are $($rules -join ', ')." }
            Confirm-Freeze
        } finally { $lock.Dispose() }
    }
}

function Request-Stop {
    $signal = [IO.File]::Open($stopPath, 'OpenOrCreate', 'Write', 'ReadWrite')
    $signal.Dispose()
    $deadline = [DateTime]::UtcNow.AddSeconds(75)
    while (!(Test-Path -LiteralPath $shutdownPath)) {
        if ([DateTime]::UtcNow -gt $deadline) { throw 'Hosting supervisor did not confirm shutdown.' }
        Start-Sleep -Milliseconds 250
    }
    $shutdown = Get-Content -Raw -LiteralPath $shutdownPath | ConvertFrom-Json
    if ($shutdown.hosting_stopped -ne $true -or $shutdown.fixture_stopped -ne $true) { throw 'Demo process shutdown was incomplete.' }
    do {
        try {
            $lock = [IO.File]::Open($requestLock, 'OpenOrCreate', 'ReadWrite', 'None')
            $lock.Dispose()
            break
        } catch [IO.IOException] {
            if ([DateTime]::UtcNow -gt $deadline) { throw 'The retrieval launcher did not release its lock.' }
            Start-Sleep -Milliseconds 250
        }
    } while ($true)
    if ($shutdown.failure) { throw "Demo stopped after a hosting failure. $($shutdown.failure)" }
    Write-Output "Demo $RunId stopped."
}

if ($Action -ne 'Stop') {
    $venvPython = (Resolve-Path -LiteralPath (Join-Path $root '.venv/Scripts/python.exe')).Path
    $entry = @(Get-Content -LiteralPath (Join-Path $root '.venv/pyvenv.cfg') | Where-Object { $_ -match '^executable\s*=' })
    if ($entry.Count -ne 1) { throw 'Expected one base interpreter in pyvenv.cfg.' }
    $basePython = (Resolve-Path -LiteralPath (($entry[0] -split '=', 2)[1]).Trim()).Path
}

if ($Action -eq 'Validate') {
    Confirm-Freeze
    # Use a disposable, private directory to verify disabled configuration and inherited ACLs.
    $check = Join-Path ([IO.Path]::GetTempPath()) ('RobinLiveDemo-' + [guid]::NewGuid().ToString('N'))
    New-PrivateDirectory $check
    try {
        $child = Join-Path $check 'private-service'
        New-Item -ItemType Directory -Path $child | Out-Null
        Confirm-PrivateDirectory $child
        Test-TorConfig (Write-TorConfig $check)
        & $basePython -I -S -B $workerScript --validate
        if ($LASTEXITCODE -ne 0) { throw 'Offline Python validation failed.' }
    } finally {
        $resolved = (Resolve-Path -LiteralPath $check).Path
        if ($resolved -cne $check) { throw 'Unexpected location for the disposable validation directory.' }
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
    Write-Output 'Offline validation passed.'
    return
}

if (!$RunId) { throw 'Specify a RunId for Start, Run, or Stop.' }
if ($Action -eq 'Start' -and !(Test-Path -LiteralPath $runtimeRoot)) {
    New-Item -ItemType Directory -Path $runtimeRoot | Out-Null
}
Confirm-PlainDirectory $runtimeRoot
$run = Join-Path $runtimeRoot $RunId
$readyPath = Join-Path $run 'ready.json'
$stopPath = Join-Path $run 'stop'
$shutdownPath = Join-Path $run 'shutdown.json'
$requestLock = Join-Path $run 'retrieval.lock'

if ($Action -eq 'Start') { Start-Hosting; return }
Confirm-PrivateDirectory $run -PrivateRoot
if ($Action -eq 'Stop') { Request-Stop; return }
Confirm-PrivateDirectory (Join-Path $run 'private-service')
Invoke-Retrieval
