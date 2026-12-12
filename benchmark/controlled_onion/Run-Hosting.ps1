# Run in a dedicated PowerShell process after owner approval.
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$run = Join-Path $PSScriptRoot 'run'
$python = Join-Path $root '.venv/Scripts/python.exe'
$torExe = 'D:\Tor Browser\Browser\TorBrowser\Tor\tor.exe'
$statusPath = Join-Path $run 'hosting-status.json'
$utf8 = New-Object Text.UTF8Encoding($false)
$fixture = $null
$hosting = $null
$ownsRun = $false

function Get-Listening([int]$Port) {
    Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue
}

function Confirm-Client {
    if ((Get-NetAdapter -Name ProTUN).Status -ne 'Up') { throw 'Proton tunnel is down.' }
    $client = @(Get-Listening 9150)
    if ($client.Count -ne 1 -or $client[0].LocalAddress -ne '127.0.0.1' -or
        (Get-Process -Id $client[0].OwningProcess).Path -ne $torExe) {
        throw 'Tor Browser must own the loopback SOCKS listener.'
    }
    return $client[0].OwningProcess
}

function Confirm-Origin {
    $listener = @(Get-Listening 8765)
    if ($fixture.HasExited -or $listener.Count -ne 1 -or $listener[0].LocalAddress -ne '127.0.0.1' -or
        $listener[0].OwningProcess -ne $originPid) {
        throw 'Fixture server no longer owns its exclusive loopback port.'
    }
}

function Write-Status($state) {
    [IO.File]::WriteAllText($statusPath, ($state | ConvertTo-Json) + [Environment]::NewLine, $utf8)
}

try {
    $clientPid = Confirm-Client
    if (@(Get-Listening 8765).Count) { throw 'Fixture port is already in use.' }
    if (Test-Path -LiteralPath $run) { throw 'An existing private runtime directory requires review.' }
    [void][IO.Directory]::CreateDirectory($run)
    $ownsRun = $true

    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($sid)
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($identity in $sid,$systemSid) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $identity, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $run -AclObject $acl
    $actual = Get-Acl -LiteralPath $run
    $rules = @($actual.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    if (!$actual.AreAccessRulesProtected -or $rules.Count -ne 2 -or
        @($rules | Where-Object { $_.IdentityReference.Value -notin @($sid.Value,$systemSid.Value) -or
            $_.AccessControlType -ne 'Allow' }).Count) {
        throw 'Private Tor runtime ACL verification failed.'
    }

    $fixtureScript = Join-Path $PSScriptRoot 'serve_fixtures.py'
    $fixture = Start-Process -FilePath $python -ArgumentList ('-I -B "' + $fixtureScript + '" --serve') -WorkingDirectory $root -WindowStyle Hidden -PassThru
    $origin = @()
    for ($i = 0; $i -lt 20 -and !$origin.Count -and !$fixture.HasExited; $i++) {
        Start-Sleep -Milliseconds 300
        $origin = @(Get-Listening 8765)
    }
    if ($fixture.HasExited -or $origin.Count -ne 1 -or $origin[0].LocalAddress -ne '127.0.0.1') {
        throw 'The fixture process did not start on the expected loopback port.'
    }
    $originPid = $origin[0].OwningProcess
    if ($originPid -ne $fixture.Id) {
        $originOwner = Get-CimInstance Win32_Process -Filter "ProcessId=$originPid"
        if ($originOwner.ParentProcessId -ne $fixture.Id) { throw 'Unexpected listener owner.' }
    }
    Confirm-Origin

    $request = [Net.HttpWebRequest]::Create('http://127.0.0.1:8765/advisories/')
    $request.Proxy = $null
    $request.AllowAutoRedirect = $false
    $request.Timeout = 3000
    $response = $request.GetResponse()
    try {
        if ([int]$response.StatusCode -ne 200) { throw 'Loopback advisory route did not respond with HTTP 200.' }
        $localHash = (Get-FileHash -InputStream $response.GetResponseStream() -Algorithm SHA256).Hash
        if ($localHash -ne '2eb11a879a58eb75fbcd98630b3e6cf57e2cc3a49fa5bc9f10a90a73044285da') {
            throw 'Loopback response differs from the pinned advisory fixture.'
        }
    } finally {
        $response.Dispose()
    }

    $staged = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'torrc.staged')
    if (@([regex]::Matches($staged,'(?m)^DisableNetwork 1\r?$')).Count -ne 1) { throw 'Missing staged network guard.' }
    $config = Join-Path $run 'torrc.active'
    [IO.File]::WriteAllText($config, ($staged -replace '(?m)^DisableNetwork 1(?=\r?$)','DisableNetwork 0'), $utf8)
    & $torExe --verify-config -f $config | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Active Tor configuration rejected.' }
    $torLog = Join-Path $run 'hosting.log'
    $hosting = Start-Process -FilePath $torExe -ArgumentList ('-f "' + $config + '"') -WorkingDirectory $root -WindowStyle Hidden -PassThru -RedirectStandardOutput $torLog -RedirectStandardError (Join-Path $run 'hosting-errors.log')
    Write-Status ([ordered]@{status='bootstrapping'; supervisor_pid=$PID; fixture_pid=$fixture.Id;
        origin_pid=$originPid; client_tor_pid=$clientPid; hosting_tor_pid=$hosting.Id; private_acl_verified=$true;
        loopback_advisory_status=200; loopback_advisory_hash_verified=$true})

    $hostnameFile = Join-Path $run 'private-service/hostname'
    $deadline = [DateTime]::UtcNow.AddMinutes(4)
    $bootReady = $null
    while (!(Test-Path -LiteralPath (Join-Path $run 'stop'))) {
        Confirm-Origin
        if ($hosting.HasExited -or (Confirm-Client) -ne $clientPid) { throw 'Hosting or client safety check failed.' }
        if (@(Get-NetTCPConnection -State Listen -OwningProcess $hosting.Id -ErrorAction SilentlyContinue).Count) {
            throw 'Hosting Tor opened an unexpected TCP listener.'
        }
        if (!$bootReady) {
            if ([DateTime]::UtcNow -gt $deadline) { throw 'Timed out waiting for hosting to bootstrap.' }
            if ((Test-Path -LiteralPath $hostnameFile -PathType Leaf) -and
                (Select-String -LiteralPath $torLog -Pattern 'Bootstrapped 100%' -Quiet)) {
                $hostname = (Get-Content -Raw -LiteralPath $hostnameFile).Trim()
                if ($hostname -cnotmatch '^[a-z2-7]{56}\.onion$') { throw 'Unexpected generated hostname.' }
                $bootReady = [DateTime]::UtcNow
                Write-Status ([ordered]@{status='bootstrapped'; supervisor_pid=$PID; fixture_pid=$fixture.Id;
                    origin_pid=$originPid; client_tor_pid=$clientPid; hosting_tor_pid=$hosting.Id;
                    private_acl_verified=$true; loopback_advisory_status=200; loopback_advisory_hash_verified=$true;
                    bootstrapped_at_utc=$bootReady.ToString('o'); hostname=$hostname})
            }
        }
        Start-Sleep -Seconds 2
    }
    Write-Status @{status='stopped'; reason='operator_stop'}
} catch {
    if ($ownsRun) { Write-Status @{status='failed'; reason=$_.Exception.Message} }
    throw
} finally {
    if ($hosting -and !$hosting.HasExited) { Stop-Process -Id $hosting.Id }
    if ($fixture -and !$fixture.HasExited) {
        if ($originPid -and $originPid -ne $fixture.Id) {
            $originOwner = Get-CimInstance Win32_Process -Filter "ProcessId=$originPid" -ErrorAction SilentlyContinue
            if ($originOwner -and $originOwner.ParentProcessId -eq $fixture.Id) { Stop-Process -Id $originPid }
        }
        Stop-Process -Id $fixture.Id -ErrorAction SilentlyContinue
    }
}
