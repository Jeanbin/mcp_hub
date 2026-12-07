param(
    [string]$Code = "",
    [string]$Name = "",
    [string]$Idle = "",
    [string]$Hub = "__HUB_URL__",
    [switch]$Foreground,
    [switch]$Insecure,
    [ValidateSet("", "auto", "python", "node", "powershell")]
    [string]$Runtime = "auto"
)

$ErrorActionPreference = "Stop"

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {}
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 12288
} catch {}

$script:InsecureCallback = $null
if ($Insecure) {
    try {
        if (-not ("OpsAgentTrustAllCerts" -as [type])) {
            Add-Type -TypeDefinition @"
using System.Net.Security;
public static class OpsAgentTrustAllCerts {
    public static readonly RemoteCertificateValidationCallback Callback = (sender, cert, chain, errors) => true;
}
"@
        }
        $script:InsecureCallback = [OpsAgentTrustAllCerts]::Callback
        [Net.ServicePointManager]::ServerCertificateValidationCallback = $script:InsecureCallback
    } catch {}
}

$Hub = if ($null -eq $Hub) { "" } else { $Hub.Trim().TrimEnd("/") }
if (-not $Code) {
    [Console]::Error.WriteLine("[ops-agent] Error: -Code <join_code> is required.")
    exit 1
}
if (-not $Hub -or $Hub -notmatch '^https?://') {
    [Console]::Error.WriteLine("[ops-agent] Error: -Hub <hub_url> is required.")
    exit 1
}

function Invoke-ProbeProcess {
    param(
        [string]$FilePath,
        [string]$Arguments,
        [int]$TimeoutMs = 4000
    )
    $proc = $null
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $FilePath
        $psi.Arguments = $Arguments
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $proc = [System.Diagnostics.Process]::Start($psi)
        if ($null -eq $proc) { return @{ Ok = $false; Output = "" } }
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit($TimeoutMs)) {
            try { $proc.Kill() } catch {}
            return @{ Ok = $false; Output = "" }
        }
        $outText = if ($outTask.Wait(1000)) { $outTask.Result } else { "" }
        try { $null = $errTask.Wait(500) } catch {}
        return @{ Ok = ($proc.ExitCode -eq 0); Output = $outText }
    } catch {
        return @{ Ok = $false; Output = "" }
    } finally {
        if ($null -ne $proc) { $proc.Dispose() }
    }
}

function Find-PythonRuntime {
    $candidates = @(
        @{ Cmd = "python"; PrefixArgs = @() },
        @{ Cmd = "python3"; PrefixArgs = @() },
        @{ Cmd = "py"; PrefixArgs = @("-3") }
    )
    $probeExpr = "import sys; print('OPS_PY_OK') if sys.version_info >= (3, 7) else sys.exit(1)"
    foreach ($c in $candidates) {
        $found = Get-Command $c.Cmd -ErrorAction SilentlyContinue
        if (-not $found -or -not $found.Source) { continue }
        $src = $found.Source
        $argStr = if ($c.PrefixArgs.Count -gt 0) {
            ($c.PrefixArgs -join " ") + " -c `"$probeExpr`""
        } else {
            "-c `"$probeExpr`""
        }
        $res = Invoke-ProbeProcess -FilePath $src -Arguments $argStr
        if ($res.Ok -and $res.Output -match "OPS_PY_OK") {
            return @{
                Label      = $c.Cmd
                FilePath   = $src
                PrefixArgs = $c.PrefixArgs
            }
        }
    }
    return $null
}

function Find-NodeRuntime {
    $found = Get-Command "node" -ErrorAction SilentlyContinue
    if (-not $found -or -not $found.Source) { return $null }
    $probeExpr = "const major = parseInt(process.versions.node.split('.')[0], 10); if (major >= 14) { console.log('OPS_NODE_OK'); } else { process.exit(1); }"
    $res = Invoke-ProbeProcess -FilePath $found.Source -Arguments "-e `"$probeExpr`""
    if ($res.Ok -and $res.Output -match "OPS_NODE_OK") {
        return @{
            Label    = "node"
            FilePath = $found.Source
        }
    }
    return $null
}

function Find-PowerShellRuntime {
    $pwsh = Get-Command "pwsh.exe" -ErrorAction SilentlyContinue
    if ($pwsh -and $pwsh.Source -and (Test-Path -LiteralPath $pwsh.Source)) {
        return @{ Label = "pwsh"; FilePath = $pwsh.Source }
    }
    $ps = Get-Command "powershell.exe" -ErrorAction SilentlyContinue
    if ($ps -and $ps.Source -and (Test-Path -LiteralPath $ps.Source)) {
        return @{ Label = "powershell"; FilePath = $ps.Source }
    }
    $fallback = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
    return @{ Label = "powershell"; FilePath = $fallback }
}

function Download-AgentFile {
    param([string]$Url, [string]$DestPath)
    $req = [System.Net.HttpWebRequest]::Create($Url)
    $req.Method = "GET"
    $req.UserAgent = "ops-agent/1.0"
    $req.Timeout = 20000
    $req.ReadWriteTimeout = 20000
    $req.KeepAlive = $false
    if ($Insecure -and $null -ne $script:InsecureCallback) {
        try {
            $req.ServerCertificateValidationCallback = $script:InsecureCallback
        } catch {}
    }
    $resp = $req.GetResponse()
    try {
        $inStream = $resp.GetResponseStream()
        $outStream = [System.IO.File]::Open($DestPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)
        try {
            $inStream.CopyTo($outStream)
        } finally {
            $outStream.Dispose()
            $inStream.Dispose()
        }
    } finally {
        $resp.Dispose()
    }
}

function Quote-WinArg {
    param([string]$Value)
    if ($null -eq $Value) { return '""' }
    if ($Value -eq "" -or $Value -match '[\s"]') {
        $escaped = $Value -replace '(\\*)"', '$1$1\"'
        $escaped = $escaped -replace '(\\+)$', '$1$1'
        return "`"$escaped`""
    }
    return $Value
}

$baseTmp = if ($env:TEMP) { $env:TEMP } else { [System.IO.Path]::GetTempPath() }
$randSuffix = [Guid]::NewGuid().ToString("N").Substring(0, 6)
$workdir = Join-Path $baseTmp "ops-agent-$PID-$randSuffix"
$null = [System.IO.Directory]::CreateDirectory($workdir)

$chosenKind = ""
$runtimeLabel = ""
$agentFile = ""
$runnerPath = ""
$prefixArgs = @()

$reqRuntime = if (-not $Runtime) { "auto" } else { $Runtime.ToLowerInvariant() }

if ($reqRuntime -eq "auto" -or $reqRuntime -eq "python") {
    $pyRt = Find-PythonRuntime
    if ($null -ne $pyRt) {
        $chosenKind = "python"
        $runtimeLabel = $pyRt.Label
        $agentFile = "agent.py"
        $runnerPath = $pyRt.FilePath
        $prefixArgs = $pyRt.PrefixArgs
    } elseif ($reqRuntime -eq "python") {
        [Console]::Error.WriteLine("[ops-agent] Error: python (>= 3.7) runtime requested but not found.")
        Remove-Item -LiteralPath $workdir -Recurse -Force -ErrorAction SilentlyContinue
        exit 1
    }
}

if (-not $chosenKind -and ($reqRuntime -eq "auto" -or $reqRuntime -eq "node")) {
    $nodeRt = Find-NodeRuntime
    if ($null -ne $nodeRt) {
        $chosenKind = "node"
        $runtimeLabel = $nodeRt.Label
        $agentFile = "agent.mjs"
        $runnerPath = $nodeRt.FilePath
        $prefixArgs = @()
    } elseif ($reqRuntime -eq "node") {
        [Console]::Error.WriteLine("[ops-agent] Error: node (>= 14) runtime requested but not found.")
        Remove-Item -LiteralPath $workdir -Recurse -Force -ErrorAction SilentlyContinue
        exit 1
    }
}

if (-not $chosenKind) {
    $psRt = Find-PowerShellRuntime
    $chosenKind = "powershell"
    $runtimeLabel = $psRt.Label
    $agentFile = "agent.ps1"
    $runnerPath = $psRt.FilePath
    $prefixArgs = @("-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File")
}

$agentPath = Join-Path $workdir $agentFile
try {
    Download-AgentFile -Url "$Hub/dl/$agentFile" -DestPath $agentPath
} catch {
    [Console]::Error.WriteLine("[ops-agent] Error: failed to download $Hub/dl/${agentFile}: $($_.Exception.Message)")
    Remove-Item -LiteralPath $workdir -Recurse -Force -ErrorAction SilentlyContinue
    exit 1
}

$agentArgs = @()
foreach ($pa in $prefixArgs) { $agentArgs += $pa }
$agentArgs += $agentPath

$logFile = Join-Path $workdir "agent.log"
$pidFile = Join-Path $workdir "agent.pid"

if ($chosenKind -eq "powershell") {
    $agentArgs += @("-Hub", $Hub, "-Code", $Code, "-Workdir", $workdir)
    if (-not $Foreground) { $agentArgs += @("-LogFile", $logFile) }
    if ($Idle -ne "") { $agentArgs += @("-Idle", $Idle) }
    if ($Name -ne "") { $agentArgs += @("-Name", $Name) }
    if ($Insecure) { $agentArgs += "-Insecure" }
} else {
    $agentArgs += @("--hub", $Hub, "--code", $Code, "--workdir", $workdir)
    if (-not $Foreground) { $agentArgs += @("--log-file", $logFile) }
    if ($Idle -ne "") { $agentArgs += @("--idle", $Idle) }
    if ($Name -ne "") { $agentArgs += @("--name", $Name) }
    if ($Insecure) { $agentArgs += "--insecure" }
}

if ($Foreground) {
    $rc = 0
    try {
        & $runnerPath @agentArgs
        if ($null -ne $LASTEXITCODE) { $rc = [int]$LASTEXITCODE }
    } finally {
        Remove-Item -LiteralPath $workdir -Recurse -Force -ErrorAction SilentlyContinue
    }
    exit $rc
}

$quotedArgs = ($agentArgs | ForEach-Object { Quote-WinArg $_ }) -join " "

try {
    # Launch via ShellExecute (no stdio redirection) so the detached agent never inherits caller pipes
    $agentProc = Start-Process -FilePath $runnerPath -ArgumentList $quotedArgs -WindowStyle Hidden -PassThru
} catch {
    [Console]::Error.WriteLine("[ops-agent] Error: failed to launch agent process ($runnerPath): $($_.Exception.Message)")
    Remove-Item -LiteralPath $workdir -Recurse -Force -ErrorAction SilentlyContinue
    exit 1
}

try {
    [System.IO.File]::WriteAllText($pidFile, [string]$agentProc.Id)
} catch {}

function Read-LogLinesSafe {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return @() }
    try {
        $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8)
            try {
                $txt = $sr.ReadToEnd()
                if (-not $txt) { return @() }
                return ($txt -split "`r?`n")
            } finally {
                $sr.Dispose()
            }
        } finally {
            $fs.Dispose()
        }
    } catch {
        return @()
    }
}

$regLine = ""
for ($i = 0; $i -lt 80; $i++) {
    $lines = Read-LogLinesSafe -Path $logFile
    foreach ($ln in $lines) {
        if ($ln -match '^REGISTERED ') {
            $regLine = $ln.Trim()
            break
        }
    }
    if ($regLine) { break }
    if ($agentProc.HasExited) { break }
    Start-Sleep -Milliseconds 200
}

if (-not $regLine) {
    $lines = Read-LogLinesSafe -Path $logFile
    foreach ($ln in $lines) {
        if ($ln -match '^REGISTERED ') {
            $regLine = $ln.Trim()
            break
        }
    }
}

if ($regLine) {
    if ($regLine -match ' idle=') {
        Write-Output "[ops-agent] Connected! $regLine runner=$runtimeLabel pid=$($agentProc.Id)"
    } else {
        $idleDisp = if ($Idle -eq "0") { "never" } elseif ($Idle -ne "") { "${Idle}m" } else { "30m" }
        Write-Output "[ops-agent] Connected! $regLine runner=$runtimeLabel pid=$($agentProc.Id) idle=$idleDisp"
    }
    Write-Output "[ops-agent] Stop manually anytime: Stop-Process -Id $($agentProc.Id) -Force (or disconnect from Hub to auto-clean $workdir)"
    exit 0
}

[Console]::Error.WriteLine("[ops-agent] Failed to register with Hub ($Hub) [runtime=$runtimeLabel]. Log output:")
$combined = @(Read-LogLinesSafe -Path $logFile | Where-Object { $_ -ne "" })
if ($combined.Count -gt 0) {
    $tailStart = [Math]::Max(0, $combined.Count - 20)
    for ($j = $tailStart; $j -lt $combined.Count; $j++) {
        [Console]::Error.WriteLine($combined[$j])
    }
} else {
    [Console]::Error.WriteLine("(no log output captured)")
}

try {
    if (-not $agentProc.HasExited) {
        Stop-Process -Id $agentProc.Id -Force -ErrorAction SilentlyContinue
        $null = $agentProc.WaitForExit(3000)
    }
} catch {}
Remove-Item -LiteralPath $workdir -Recurse -Force -ErrorAction SilentlyContinue
exit 1
