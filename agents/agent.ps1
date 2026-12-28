param(
    [Parameter(Mandatory = $true)][string]$Hub,
    [string]$Code = "",
    [string]$Name = "",
    [string]$Idle = "",
    [string]$Workdir = "",
    [string]$LogFile = "",
    [switch]$Insecure,
    [switch]$DirectOnly,
    [string]$DirectAgentId = "",
    [string]$DirectToken = "",
    [int]$DirectLeaseSec = 300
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

$USER_AGENT = "ops-agent/1.0"
$UTF8_NO_BOM = New-Object System.Text.UTF8Encoding($false)
$UTF8_STRICT = New-Object System.Text.UTF8Encoding($false, $true)
$script:StopRequested = $false

function Write-AgentLog {
    param([string]$Message, [switch]$IsErr)
    try {
        if ($IsErr) {
            [Console]::Error.WriteLine($Message)
            [Console]::Error.Flush()
        } else {
            [Console]::Out.WriteLine($Message)
            [Console]::Out.Flush()
        }
    } catch {}
    if ($LogFile) {
        try {
            [System.IO.File]::AppendAllText($LogFile, ($Message + "`n"), $UTF8_NO_BOM)
        } catch {}
    }
}

try {
    [Console]::OutputEncoding = $UTF8_NO_BOM
} catch {}

try {
    [Console]::add_CancelKeyPress({
        param($sender, $eventArgs)
        $eventArgs.Cancel = $true
        $script:StopRequested = $true
    })
} catch {}

function Get-PowerShellBin {
    $pwsh = Get-Command "pwsh.exe" -ErrorAction SilentlyContinue
    if ($pwsh -and $pwsh.Source -and (Test-Path -LiteralPath $pwsh.Source)) {
        return $pwsh.Source
    }
    $ps = Get-Command "powershell.exe" -ErrorAction SilentlyContinue
    if ($ps -and $ps.Source -and (Test-Path -LiteralPath $ps.Source)) {
        return $ps.Source
    }
    $fallback = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
    if (Test-Path -LiteralPath $fallback) {
        return $fallback
    }
    return "powershell.exe"
}

function Extract-ErrorMessage {
    param($RespObj, [string]$RawErr)
    if ($null -ne $RespObj) {
        if ($RespObj.PSObject.Properties["error"] -and $RespObj.error) {
            return [string]$RespObj.error
        }
        $parts = @()
        foreach ($k in @("title", "detail", "message")) {
            if ($RespObj.PSObject.Properties[$k] -and $RespObj.$k) {
                $val = ([string]$RespObj.$k).Trim()
                if ($val) { $parts += $val }
            }
        }
        if ($parts.Count -gt 0) {
            return ($parts -join " - ")
        }
    }
    $clean = if ($null -eq $RawErr) { "" } else { $RawErr.Trim() }
    if ($clean) { return $clean }
    return "unknown error"
}

function Invoke-HubJson {
    param(
        [string]$Url,
        [string]$Method = "GET",
        $Payload = $null,
        [string]$Token = "",
        [int]$TimeoutSec = 35
    )

    $req = $null
    try {
        $req = [System.Net.HttpWebRequest]::Create($Url)
        $req.Method = $Method
        $req.Accept = "application/json"
        $req.AutomaticDecompression = [System.Net.DecompressionMethods]::GZip
        $req.UserAgent = $USER_AGENT
        $req.Timeout = $TimeoutSec * 1000
        $req.ReadWriteTimeout = $TimeoutSec * 1000
        $req.KeepAlive = $false
        if ($Insecure -and $null -ne $script:InsecureCallback) {
            try {
                $req.ServerCertificateValidationCallback = $script:InsecureCallback
            } catch {}
        }
        if ($Token) {
            $req.Headers["Authorization"] = "Bearer $Token"
        }
        if ($null -ne $Payload) {
            $jsonStr = $Payload | ConvertTo-Json -Depth 10 -Compress
            $bodyBytes = $UTF8_NO_BOM.GetBytes($jsonStr)
            $req.ContentType = "application/json; charset=utf-8"
            if ($bodyBytes.Length -ge 2048) {
                $gzMs = New-Object System.IO.MemoryStream
                try {
                    $gzStream = New-Object System.IO.Compression.GZipStream($gzMs, [System.IO.Compression.CompressionMode]::Compress, $true)
                    try {
                        $gzStream.Write($bodyBytes, 0, $bodyBytes.Length)
                    } finally {
                        $gzStream.Dispose()
                    }
                    $compressedBytes = $gzMs.ToArray()
                    if ($compressedBytes.Length -lt $bodyBytes.Length) {
                        $bodyBytes = $compressedBytes
                        $req.Headers["Content-Encoding"] = "gzip"
                    }
                } finally {
                    $gzMs.Dispose()
                }
            }
            $req.ContentLength = $bodyBytes.Length
            $reqStream = $req.GetRequestStream()
            try {
                $reqStream.Write($bodyBytes, 0, $bodyBytes.Length)
            } finally {
                $reqStream.Dispose()
            }
        }

        $resp = $req.GetResponse()
        try {
            $status = [int]$resp.StatusCode
            $raw = ""
            $stream = $resp.GetResponseStream()
            if ($null -ne $stream) {
                $reader = New-Object System.IO.StreamReader($stream, $UTF8_NO_BOM)
                try {
                    $raw = $reader.ReadToEnd()
                } finally {
                    $reader.Dispose()
                }
            }
            $parsed = $null
            if (-not [string]::IsNullOrWhiteSpace($raw)) {
                try {
                    $parsed = $raw | ConvertFrom-Json
                } catch {
                    $parsed = $null
                }
            }
            return @{ Status = $status; Data = $parsed; Raw = $raw }
        } finally {
            $resp.Dispose()
        }
    } catch [System.Net.WebException] {
        $webResp = $_.Exception.Response
        if ($null -ne $webResp) {
            try {
                $status = [int]$webResp.StatusCode
                $raw = ""
                $stream = $webResp.GetResponseStream()
                if ($null -ne $stream) {
                    $reader = New-Object System.IO.StreamReader($stream, $UTF8_NO_BOM)
                    try {
                        $raw = $reader.ReadToEnd()
                    } finally {
                        $reader.Dispose()
                    }
                }
                $parsed = $null
                if (-not [string]::IsNullOrWhiteSpace($raw)) {
                    try {
                        $parsed = $raw | ConvertFrom-Json
                    } catch {
                        $parsed = $null
                    }
                }
                return @{ Status = $status; Data = $parsed; Raw = $raw }
            } finally {
                $webResp.Dispose()
            }
        }
        return @{ Status = 0; Data = $null; Raw = $_.Exception.Message }
    } catch {
        return @{ Status = 0; Data = $null; Raw = $_.Exception.Message }
    }
}

function Decode-SmartBytes {
    param([byte[]]$Data)
    if ($null -eq $Data -or $Data.Length -eq 0) {
        return ""
    }
    try {
        return $UTF8_STRICT.GetString($Data)
    } catch {
        try {
            return [System.Text.Encoding]::Default.GetString($Data)
        } catch {
            return $UTF8_NO_BOM.GetString($Data)
        }
    }
}

function Truncate-Bytes {
    param([byte[]]$Data, [int]$MaxBytes)
    if ($null -eq $Data -or $Data.Length -eq 0) {
        return @{ Text = ""; Truncated = $false }
    }
    if ($Data.Length -le $MaxBytes) {
        return @{ Text = (Decode-SmartBytes $Data); Truncated = $false }
    }
    $slice = New-Object byte[] $MaxBytes
    [Array]::Copy($Data, 0, $slice, 0, $MaxBytes)
    $isUtf8 = $false
    try {
        $null = $UTF8_STRICT.GetString($Data)
        $isUtf8 = $true
    } catch {
        $isUtf8 = $false
    }
    if ($isUtf8) {
        return @{ Text = $UTF8_NO_BOM.GetString($slice); Truncated = $true }
    }
    return @{ Text = (Decode-SmartBytes $slice); Truncated = $true }
}

function Stop-ProcessTree {
    param([int]$TargetPid)
    if ($TargetPid -le 0) { return }
    try {
        $tk = New-Object System.Diagnostics.ProcessStartInfo
        $tk.FileName = "taskkill.exe"
        $tk.Arguments = "/F /T /PID $TargetPid"
        $tk.UseShellExecute = $false
        $tk.CreateNoWindow = $true
        $tk.RedirectStandardOutput = $true
        $tk.RedirectStandardError = $true
        $p = [System.Diagnostics.Process]::Start($tk)
        if ($null -ne $p) {
            $null = $p.WaitForExit(5000)
            $p.Dispose()
        }
    } catch {}
}

function Filter-TextLines {
    param([string]$Text, [string]$GrepText, $TailLines)
    if ([string]::IsNullOrEmpty($Text) -or ([string]::IsNullOrEmpty($GrepText) -and $null -eq $TailLines)) {
        return $Text
    }
    $lines = New-Object System.Collections.Generic.List[string]
    $pos = 0
    while ($pos -lt $Text.Length) {
        $nl = $Text.IndexOf([char]10, $pos)
        if ($nl -lt 0) {
            $lines.Add($Text.Substring($pos))
            break
        } else {
            $lines.Add($Text.Substring($pos, $nl - $pos + 1))
            $pos = $nl + 1
        }
    }
    $kept = New-Object System.Collections.Generic.List[string]
    foreach ($ln in $lines) {
        if ([string]::IsNullOrEmpty($GrepText) -or $ln.Contains($GrepText)) {
            $kept.Add($ln)
        }
    }
    if ($null -ne $TailLines -and [int]$TailLines -gt 0 -and $kept.Count -gt [int]$TailLines) {
        $startIdx = $kept.Count - [int]$TailLines
        $sliced = New-Object System.Collections.Generic.List[string]
        for ($i = $startIdx; $i -lt $kept.Count; $i++) {
            $sliced.Add($kept[$i])
        }
        $kept = $sliced
    }
    return [string]::Join("", $kept.ToArray())
}

function Invoke-ExecCmdTask {
    param($Task)
    $cmd = if ($null -ne $Task.cmd) { [string]$Task.cmd } else { "" }
    $timeoutSec = 30
    if ($Task.PSObject.Properties["timeout_seconds"] -and $null -ne $Task.timeout_seconds) {
        try { $timeoutSec = [int]$Task.timeout_seconds } catch {}
    }
    $timeoutSec = [Math]::Max(1, [Math]::Min(120, $timeoutSec))

    $maxBytes = 32768
    if ($Task.PSObject.Properties["max_bytes"] -and $null -ne $Task.max_bytes) {
        try { $maxBytes = [int]$Task.max_bytes } catch {}
    }
    $maxBytes = [Math]::Max(512, [Math]::Min(262144, $maxBytes))

    $grepText = if ($Task.PSObject.Properties["grep"] -and $null -ne $Task.grep) { [string]$Task.grep } else { "" }
    $tailLines = $null
    if ($Task.PSObject.Properties["tail_lines"] -and $null -ne $Task.tail_lines) {
        try { $tailLines = [Math]::Max(1, [Math]::Min(5000, [int]$Task.tail_lines)) } catch {}
    }

    $cwd = ""
    if ($Task.PSObject.Properties["cwd"] -and $null -ne $Task.cwd) {
        $cwd = ([string]$Task.cwd).Trim()
    }
    if ($cwd -and -not (Test-Path -LiteralPath $cwd -PathType Container)) {
        return @{ ok = $false; exit_code = 1; error = "cwd does not exist: $cwd" }
    }

    $wrapped = @(
        'try { [Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}',
        'try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}',
        '$OutputEncoding = New-Object System.Text.UTF8Encoding($false)',
        '$global:LASTEXITCODE = 0',
        $cmd,
        '$__ops_ok = $?',
        'if ($null -ne $global:LASTEXITCODE -and $global:LASTEXITCODE -ne 0) { exit $global:LASTEXITCODE }',
        'if (-not $__ops_ok) { exit 1 }',
        'exit 0'
    ) -join "`n"
    $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($wrapped))
    $psBin = Get-PowerShellBin

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $psBin
    $psi.Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $encoded"
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    if ($cwd) {
        $psi.WorkingDirectory = $cwd
    }

    $proc = $null
    $outMs = New-Object System.IO.MemoryStream
    $errMs = New-Object System.IO.MemoryStream
    try {
        $proc = New-Object System.Diagnostics.Process
        $proc.StartInfo = $psi
        $null = $proc.Start()
        try { $proc.StandardInput.Close() } catch {}

        $outTask = $proc.StandardOutput.BaseStream.CopyToAsync($outMs)
        $errTask = $proc.StandardError.BaseStream.CopyToAsync($errMs)

        $finished = $proc.WaitForExit($timeoutSec * 1000)
        if (-not $finished) {
            Stop-ProcessTree -TargetPid $proc.Id
            try { $proc.Kill() } catch {}
            try { $null = $outTask.Wait(1500) } catch {}
            try { $null = $errTask.Wait(1500) } catch {}
            $half = [Math]::Max(256, [int][Math]::Floor($maxBytes / 2))
            $outRes = Truncate-Bytes -Data $outMs.ToArray() -MaxBytes $half
            $errRes = Truncate-Bytes -Data $errMs.ToArray() -MaxBytes $half
            return @{
                ok        = $false
                exit_code = 124
                stdout    = $outRes.Text
                stderr    = $errRes.Text
                truncated = $true
                error     = "command timed out after ${timeoutSec}s"
            }
        }

        try { $null = $outTask.Wait(3000) } catch {}
        try { $null = $errTask.Wait(3000) } catch {}

        $outRawBytes = $outMs.ToArray()
        $errRawBytes = $errMs.ToArray()
        $filteredFlag = $false
        if (-not [string]::IsNullOrEmpty($grepText) -or $null -ne $tailLines) {
            $outRawBytes = $UTF8_NO_BOM.GetBytes((Filter-TextLines -Text (Decode-SmartBytes $outRawBytes) -GrepText $grepText -TailLines $tailLines))
            $errRawBytes = $UTF8_NO_BOM.GetBytes((Filter-TextLines -Text (Decode-SmartBytes $errRawBytes) -GrepText $grepText -TailLines $tailLines))
            $filteredFlag = $true
        }
        $half = [Math]::Max(256, [int][Math]::Floor($maxBytes / 2))
        $outRes = Truncate-Bytes -Data $outRawBytes -MaxBytes $maxBytes
        $outLen = $UTF8_NO_BOM.GetByteCount($outRes.Text)
        $rem = [Math]::Max(256, $maxBytes - $outLen)
        $errLimit = if ($outRes.Truncated) { [Math]::Min($half, $rem) } else { $rem }
        $errRes = Truncate-Bytes -Data $errRawBytes -MaxBytes $errLimit
        $exitCode = [int]$proc.ExitCode
        $resObj = @{
            ok        = ($exitCode -eq 0)
            exit_code = $exitCode
            stdout    = $outRes.Text
            stderr    = $errRes.Text
            truncated = ($outRes.Truncated -or $errRes.Truncated)
        }
        if ($filteredFlag) {
            $resObj["filtered"] = $true
        }
        return $resObj
    } catch {
        return @{ ok = $false; exit_code = 1; error = $_.Exception.Message }
    } finally {
        if ($null -ne $proc) { $proc.Dispose() }
        $outMs.Dispose()
        $errMs.Dispose()
    }
}

function Invoke-ReadFileTask {
    param($Task)
    $filePath = if ($Task.PSObject.Properties["path"] -and $null -ne $Task.path) { ([string]$Task.path).Trim() } else { "" }
    if (-not $filePath) {
        return @{ ok = $false; error = "path is required" }
    }
    if (-not (Test-Path -LiteralPath $filePath -PathType Leaf)) {
        return @{ ok = $false; error = "file not found: $filePath" }
    }

    $tailLines = 200
    if ($Task.PSObject.Properties["tail_lines"] -and $null -ne $Task.tail_lines) {
        try { $tailLines = [int]$Task.tail_lines } catch {}
    }
    $tailLines = [Math]::Max(1, [Math]::Min(5000, $tailLines))

    $hasStart = $Task.PSObject.Properties["start_line"] -and $null -ne $Task.start_line
    $hasEnd = $Task.PSObject.Properties["end_line"] -and $null -ne $Task.end_line
    $startLine = if ($hasStart) { [int]$Task.start_line } else { $null }
    $endLine = if ($hasEnd) { [int]$Task.end_line } else { $null }

    $grepText = if ($Task.PSObject.Properties["grep"] -and $null -ne $Task.grep) { [string]$Task.grep } else { "" }

    $maxBytes = 65536
    if ($Task.PSObject.Properties["max_bytes"] -and $null -ne $Task.max_bytes) {
        try { $maxBytes = [int]$Task.max_bytes } catch {}
    }
    $maxBytes = [Math]::Max(512, [Math]::Min(262144, $maxBytes))

    try {
        $fullPath = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine((Get-Location).Path, $filePath))
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
            return @{ ok = $false; error = "file not found: $filePath" }
        }
        $rawBytes = [System.IO.File]::ReadAllBytes($fullPath)
        $rawText = Decode-SmartBytes $rawBytes
        $lines = New-Object System.Collections.Generic.List[string]
        if ($rawText.Length -gt 0) {
            $pos = 0
            while ($pos -lt $rawText.Length) {
                $nl = $rawText.IndexOf([char]10, $pos)
                if ($nl -lt 0) {
                    $lines.Add($rawText.Substring($pos))
                    break
                } else {
                    $lines.Add($rawText.Substring($pos, $nl - $pos + 1))
                    $pos = $nl + 1
                }
            }
        }

        $totalLines = $lines.Count
        $selected = New-Object System.Collections.Generic.List[string]
        $selectedNums = New-Object System.Collections.Generic.List[int]
        if ($hasStart -or $hasEnd) {
            $sIdx = if ($hasStart -and $startLine -gt 1) { $startLine - 1 } else { 0 }
            $eIdx = if ($hasEnd) { [Math]::Min($totalLines, [Math]::Max(0, $endLine)) } else { $totalLines }
            for ($i = $sIdx; $i -lt $eIdx; $i++) {
                $ln = $lines[$i]
                if (-not $grepText -or $ln.Contains($grepText)) {
                    $selected.Add($ln)
                    $selectedNums.Add($i + 1)
                }
            }
        } else {
            $filtered = New-Object System.Collections.Generic.List[string]
            $filteredNums = New-Object System.Collections.Generic.List[int]
            for ($i = 0; $i -lt $totalLines; $i++) {
                $ln = $lines[$i]
                if (-not $grepText -or $ln.Contains($grepText)) {
                    $filtered.Add($ln)
                    $filteredNums.Add($i + 1)
                }
            }
            $takeStart = [Math]::Max(0, $filtered.Count - $tailLines)
            for ($i = $takeStart; $i -lt $filtered.Count; $i++) {
                $selected.Add($filtered[$i])
                $selectedNums.Add($filteredNums[$i])
            }
        }

        $joined = [string]::Join("", $selected.ToArray())
        $joinedBytes = $UTF8_NO_BOM.GetBytes($joined)
        $truncated = $joinedBytes.Length -gt $maxBytes
        if ($truncated) {
            $content = $UTF8_NO_BOM.GetString($joinedBytes, $joinedBytes.Length - $maxBytes, $maxBytes)
        } else {
            $content = $joined
        }

        $resObj = @{
            ok             = $true
            path           = $filePath
            total_lines    = $totalLines
            returned_lines = $selected.Count
            truncated      = $truncated
            content        = $content
        }
        if ($selectedNums.Count -gt 0) {
            $resObj["start_line"] = $selectedNums[0]
            $resObj["end_line"] = $selectedNums[$selectedNums.Count - 1]
        }
        return $resObj
    } catch {
        return @{ ok = $false; error = $_.Exception.Message }
    }
}

function Invoke-PatchFileTask {
    param($Task)
    $remotePath = if ($Task.PSObject.Properties["remote_path"] -and $null -ne $Task.remote_path) { ([string]$Task.remote_path).Trim() } else { "" }
    if (-not $remotePath) {
        return @{ ok = $false; error = "remote_path is required" }
    }
    $oldText = if ($Task.PSObject.Properties["old_text"] -and $null -ne $Task.old_text) { [string]$Task.old_text } else { "" }
    $newText = if ($Task.PSObject.Properties["new_text"] -and $null -ne $Task.new_text) { [string]$Task.new_text } else { "" }
    $replaceAll = $false
    if ($Task.PSObject.Properties["replace_all"] -and $null -ne $Task.replace_all) {
        $replaceAll = [bool]$Task.replace_all
    }
    $createBackup = $false
    if ($Task.PSObject.Properties["create_backup"] -and $null -ne $Task.create_backup) {
        $createBackup = [bool]$Task.create_backup
    }
    if ([string]::IsNullOrEmpty($oldText)) {
        return @{ ok = $false; error = "old_text must be non-empty" }
    }

    $tmpPath = ""
    try {
        $fullPath = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine((Get-Location).Path, $remotePath))
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
            return @{ ok = $false; error = "file not found: $remotePath" }
        }
        $origBytes = [System.IO.File]::ReadAllBytes($fullPath)
        $content = Decode-SmartBytes $origBytes

        $count = 0
        $searchIdx = 0
        $firstIdx = -1
        while ($true) {
            $found = $content.IndexOf($oldText, $searchIdx, [System.StringComparison]::Ordinal)
            if ($found -lt 0) { break }
            if ($firstIdx -lt 0) { $firstIdx = $found }
            $count++
            $searchIdx = $found + $oldText.Length
        }
        if ($count -eq 0) {
            return @{ ok = $false; error = "old_text not found in $remotePath" }
        }
        if ($count -gt 1 -and -not $replaceAll) {
            return @{ ok = $false; error = "old_text matched $count times in $remotePath; provide more context or set replace_all=true" }
        }

        if ($replaceAll) {
            $updated = $content.Replace($oldText, $newText)
            $replacements = $count
        } else {
            $updated = $content.Substring(0, $firstIdx) + $newText + $content.Substring($firstIdx + $oldText.Length)
            $replacements = 1
        }
        $newBytes = $UTF8_NO_BOM.GetBytes($updated)

        $backupPath = ""
        if ($createBackup) {
            $backupPath = "$remotePath.bak"
            [System.IO.File]::WriteAllBytes("$fullPath.bak", $origBytes)
        }

        $parent = [System.IO.Path]::GetDirectoryName($fullPath)
        $baseName = [System.IO.Path]::GetFileName($fullPath)
        $randHex = ([guid]::NewGuid().ToString("N")).Substring(0, 8)
        $tmpPath = [System.IO.Path]::Combine($parent, ".$baseName.ops-patch.$PID.$randHex")
        [System.IO.File]::WriteAllBytes($tmpPath, $newBytes)
        try {
            [System.IO.File]::Replace($tmpPath, $fullPath, $null)
        } catch {
            Move-Item -LiteralPath $tmpPath -Destination $fullPath -Force
        }
        $tmpPath = ""

        $out = @{
            ok            = $true
            remote_path   = $remotePath
            replacements  = $replacements
            bytes_written = $newBytes.Length
        }
        if ($backupPath) {
            $out["backup_path"] = $backupPath
        }
        return $out
    } catch {
        return @{ ok = $false; error = $_.Exception.Message }
    } finally {
        if ($tmpPath -and (Test-Path -LiteralPath $tmpPath)) {
            try { Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue } catch {}
        }
    }
}

function Invoke-UploadFileTask {
    param($Task)
    $remotePath = if ($Task.PSObject.Properties["remote_path"] -and $null -ne $Task.remote_path) { ([string]$Task.remote_path).Trim() } else { "" }
    if (-not $remotePath) {
        return @{ ok = $false; error = "remote_path is required" }
    }
    $content = if ($Task.PSObject.Properties["content"] -and $null -ne $Task.content) { [string]$Task.content } else { "" }
    $isB64 = $false
    if ($Task.PSObject.Properties["is_base64"] -and $null -ne $Task.is_base64) {
        $isB64 = [bool]$Task.is_base64
    }

    try {
        $fullPath = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine((Get-Location).Path, $remotePath))
        $parent = [System.IO.Path]::GetDirectoryName($fullPath)
        if ($parent) {
            $null = [System.IO.Directory]::CreateDirectory($parent)
        }
        if ($isB64) {
            $raw = [Convert]::FromBase64String($content)
        } else {
            $raw = $UTF8_NO_BOM.GetBytes($content)
        }
        [System.IO.File]::WriteAllBytes($fullPath, $raw)
        return @{
            ok            = $true
            remote_path   = $remotePath
            bytes_written = $raw.Length
        }
    } catch {
        return @{ ok = $false; error = $_.Exception.Message }
    }
}

function Invoke-FetchFileTask {
    param(
        $Task,
        [string]$HubBase,
        [string]$AgentId,
        [string]$AgentToken,
        [string]$ApiPrefix = "/api/agent"
    )
    $remotePath = if ($Task.PSObject.Properties["remote_path"] -and $null -ne $Task.remote_path) { ([string]$Task.remote_path).Trim() } else { "" }
    $fileId = if ($Task.PSObject.Properties["file_id"] -and $null -ne $Task.file_id) { ([string]$Task.file_id).Trim() } else { "" }
    $dlToken = if ($Task.PSObject.Properties["download_token"] -and $null -ne $Task.download_token) { ([string]$Task.download_token).Trim() } else { "" }
    $expectedSha = if ($Task.PSObject.Properties["sha256"] -and $null -ne $Task.sha256) { ([string]$Task.sha256).Trim().ToLowerInvariant() } else { "" }
    $timeoutSec = 120
    if ($Task.PSObject.Properties["timeout_seconds"] -and $null -ne $Task.timeout_seconds) {
        try { $timeoutSec = [int]$Task.timeout_seconds } catch {}
    }
    $timeoutSec = [Math]::Max(10, [Math]::Min(600, $timeoutSec))

    if (-not $remotePath) { return @{ ok = $false; error = "remote_path is required" } }
    if (-not $fileId -or -not $dlToken) { return @{ ok = $false; error = "file_id and download_token are required" } }

    $tmpPath = ""
    $sha = $null
    try {
        $fullPath = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine((Get-Location).Path, $remotePath))
        $parent = [System.IO.Path]::GetDirectoryName($fullPath)
        if ($parent) {
            $null = [System.IO.Directory]::CreateDirectory($parent)
        }
        $randHex = ([guid]::NewGuid().ToString("N")).Substring(0, 8)
        $tmpName = "." + [System.IO.Path]::GetFileName($fullPath) + ".ops-tmp.$PID.$randHex"
        $tmpPath = if ($parent) { Join-Path $parent $tmpName } else { $tmpName }

        $encId = [System.Uri]::EscapeDataString($AgentId)
        $encFid = [System.Uri]::EscapeDataString($fileId)
        $encTok = [System.Uri]::EscapeDataString($dlToken)
        $url = "$HubBase$ApiPrefix/file?id=$encId&file_id=$encFid&token=$encTok"

        $req = [System.Net.HttpWebRequest]::Create($url)
        $req.Method = "GET"
        $req.UserAgent = $USER_AGENT
        $req.Timeout = $timeoutSec * 1000
        $req.ReadWriteTimeout = $timeoutSec * 1000
        $req.KeepAlive = $false
        if ($Insecure -and $null -ne $script:InsecureCallback) {
            try { $req.ServerCertificateValidationCallback = $script:InsecureCallback } catch {}
        }
        if ($AgentToken) {
            $req.Headers["Authorization"] = "Bearer $AgentToken"
        }

        $sha = [System.Security.Cryptography.SHA256]::Create()
        [long]$totalBytes = 0
        $resp = $req.GetResponse()
        try {
            $status = [int]$resp.StatusCode
            if ($status -ne 200) {
                return @{ ok = $false; error = "hub download failed with HTTP $status" }
            }
            $respStream = $resp.GetResponseStream()
            $fs = [System.IO.File]::Open($tmpPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            try {
                $buf = New-Object byte[] 65536
                while ($true) {
                    $read = $respStream.Read($buf, 0, $buf.Length)
                    if ($read -le 0) { break }
                    $null = $sha.TransformBlock($buf, 0, $read, $buf, 0)
                    $fs.Write($buf, 0, $read)
                    $totalBytes += $read
                }
                $null = $sha.TransformFinalBlock((New-Object byte[] 0), 0, 0)
            } finally {
                $fs.Dispose()
                if ($null -ne $respStream) { $respStream.Dispose() }
            }
        } finally {
            $resp.Dispose()
        }

        $actualSha = ([System.BitConverter]::ToString($sha.Hash) -replace "-", "").ToLowerInvariant()
        if ($expectedSha -and $actualSha -ne $expectedSha) {
            return @{ ok = $false; error = "sha256 mismatch: expected $expectedSha, got $actualSha" }
        }
        if (Test-Path -LiteralPath $fullPath) {
            [System.IO.File]::Delete($fullPath)
        }
        [System.IO.File]::Move($tmpPath, $fullPath)
        $tmpPath = ""
        return @{
            ok            = $true
            remote_path   = $remotePath
            bytes_written = $totalBytes
            sha256        = $actualSha
        }
    } catch [System.Net.WebException] {
        $webResp = $_.Exception.Response
        if ($null -ne $webResp) {
            try {
                $status = [int]$webResp.StatusCode
                $errBody = ""
                $s = $webResp.GetResponseStream()
                if ($null -ne $s) {
                    $r = New-Object System.IO.StreamReader($s, $UTF8_NO_BOM)
                    try { $errBody = $r.ReadToEnd().Trim() } finally { $r.Dispose() }
                }
                return @{ ok = $false; error = "HTTP ${status}: $(if ($errBody) { $errBody } else { $_.Exception.Message })" }
            } finally {
                $webResp.Dispose()
            }
        }
        return @{ ok = $false; error = $_.Exception.Message }
    } catch {
        return @{ ok = $false; error = $_.Exception.Message }
    } finally {
        if ($null -ne $sha) { $sha.Dispose() }
        if ($tmpPath -and (Test-Path -LiteralPath $tmpPath)) {
            try { [System.IO.File]::Delete($tmpPath) } catch {}
        }
    }
}

function Invoke-PushFileTask {
    param(
        $Task,
        [string]$HubBase,
        [string]$AgentId,
        [string]$AgentToken,
        [string]$ApiPrefix = "/api/agent"
    )
    $remotePath = if ($Task.PSObject.Properties["remote_path"] -and $null -ne $Task.remote_path) { ([string]$Task.remote_path).Trim() } else { "" }
    $grantId = if ($Task.PSObject.Properties["grant_id"] -and $null -ne $Task.grant_id) { ([string]$Task.grant_id).Trim() } else { "" }
    $upToken = if ($Task.PSObject.Properties["upload_token"] -and $null -ne $Task.upload_token) { ([string]$Task.upload_token).Trim() } else { "" }
    $timeoutSec = 120
    if ($Task.PSObject.Properties["timeout_seconds"] -and $null -ne $Task.timeout_seconds) {
        try { $timeoutSec = [int]$Task.timeout_seconds } catch {}
    }
    $timeoutSec = [Math]::Max(10, [Math]::Min(600, $timeoutSec))
    [long]$maxBytes = 0
    if ($Task.PSObject.Properties["max_bytes"] -and $null -ne $Task.max_bytes) {
        try { $maxBytes = [long]$Task.max_bytes } catch {}
    }

    if (-not $remotePath) { return @{ ok = $false; error = "remote_path is required" } }
    if (-not $grantId -or -not $upToken) { return @{ ok = $false; error = "grant_id and upload_token are required" } }

    $sha = $null
    try {
        $fullPath = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine((Get-Location).Path, $remotePath))
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
            return @{ ok = $false; error = "file not found: $remotePath" }
        }
        $fi = New-Object System.IO.FileInfo($fullPath)
        [long]$fileSize = $fi.Length
        if ($maxBytes -gt 0 -and $fileSize -gt $maxBytes) {
            return @{ ok = $false; error = "file too large ($fileSize bytes, limit $maxBytes bytes)" }
        }

        $encId = [System.Uri]::EscapeDataString($AgentId)
        $encGid = [System.Uri]::EscapeDataString($grantId)
        $encTok = [System.Uri]::EscapeDataString($upToken)
        $url = "$HubBase$ApiPrefix/upload_file?id=$encId&grant_id=$encGid&token=$encTok"

        $req = [System.Net.HttpWebRequest]::Create($url)
        $req.Method = "POST"
        $req.ContentType = "application/octet-stream"
        $req.ContentLength = $fileSize
        $req.Accept = "application/json"
        $req.UserAgent = $USER_AGENT
        $req.Timeout = $timeoutSec * 1000
        $req.ReadWriteTimeout = $timeoutSec * 1000
        $req.AllowWriteStreamBuffering = $false
        $req.KeepAlive = $false
        if ($Insecure -and $null -ne $script:InsecureCallback) {
            try { $req.ServerCertificateValidationCallback = $script:InsecureCallback } catch {}
        }
        if ($AgentToken) {
            $req.Headers["Authorization"] = "Bearer $AgentToken"
        }

        $sha = [System.Security.Cryptography.SHA256]::Create()
        [long]$totalSent = 0
        $reqStream = $req.GetRequestStream()
        $fs = [System.IO.File]::Open($fullPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            $buf = New-Object byte[] 65536
            while ($true) {
                $read = $fs.Read($buf, 0, $buf.Length)
                if ($read -le 0) { break }
                $null = $sha.TransformBlock($buf, 0, $read, $buf, 0)
                $reqStream.Write($buf, 0, $read)
                $totalSent += $read
            }
            $null = $sha.TransformFinalBlock((New-Object byte[] 0), 0, 0)
        } finally {
            $fs.Dispose()
            $reqStream.Dispose()
        }

        $resp = $req.GetResponse()
        $raw = ""
        $status = 0
        try {
            $status = [int]$resp.StatusCode
            $s = $resp.GetResponseStream()
            if ($null -ne $s) {
                $r = New-Object System.IO.StreamReader($s, $UTF8_NO_BOM)
                try { $raw = $r.ReadToEnd().Trim() } finally { $r.Dispose() }
            }
        } finally {
            $resp.Dispose()
        }

        $parsed = $null
        if (-not [string]::IsNullOrWhiteSpace($raw)) {
            try { $parsed = $raw | ConvertFrom-Json } catch { $parsed = $null }
        }
        if ($status -ne 200 -or $null -eq $parsed -or -not $parsed.ok) {
            $errMsg = Extract-ErrorMessage -RespObj $parsed -RawErr $raw
            return @{ ok = $false; error = "HTTP ${status}: $errMsg" }
        }

        $actualSha = ([System.BitConverter]::ToString($sha.Hash) -replace "-", "").ToLowerInvariant()
        $hubSha = if ($parsed.PSObject.Properties["sha256"] -and $null -ne $parsed.sha256) { ([string]$parsed.sha256).Trim().ToLowerInvariant() } else { "" }
        if ($hubSha -and $hubSha -ne $actualSha) {
            return @{ ok = $false; error = "sha256 mismatch: local $actualSha, hub $hubSha" }
        }
        return @{
            ok          = $true
            remote_path = $remotePath
            bytes_sent  = $totalSent
            sha256      = $actualSha
        }
    } catch [System.Net.WebException] {
        $webResp = $_.Exception.Response
        if ($null -ne $webResp) {
            try {
                $status = [int]$webResp.StatusCode
                $errBody = ""
                $s = $webResp.GetResponseStream()
                if ($null -ne $s) {
                    $r = New-Object System.IO.StreamReader($s, $UTF8_NO_BOM)
                    try { $errBody = $r.ReadToEnd().Trim() } finally { $r.Dispose() }
                }
                return @{ ok = $false; error = "HTTP ${status}: $(if ($errBody) { $errBody } else { $_.Exception.Message })" }
            } finally {
                $webResp.Dispose()
            }
        }
        return @{ ok = $false; error = $_.Exception.Message }
    } catch {
        return @{ ok = $false; error = $_.Exception.Message }
    } finally {
        if ($null -ne $sha) { $sha.Dispose() }
    }
}

function Get-LanIps {
    param([string]$HubUrl)
    $allowLoopback = $false
    try {
        $u = [System.Uri]::new($HubUrl)
        $h = $u.Host.ToLowerInvariant()
        if ($h -eq "localhost" -or $h -eq "127.0.0.1" -or $h -eq "::1" -or $h.StartsWith("127.")) {
            $allowLoopback = $true
        }
    } catch {}
    $found = New-Object System.Collections.Generic.List[string]
    $seen = New-Object System.Collections.Generic.HashSet[string]
    try {
        foreach ($ni in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ($ni.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) { continue }
            $props = $ni.GetIPProperties()
            foreach ($ua in $props.UnicastAddresses) {
                $addr = $ua.Address
                if ($addr.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { continue }
                $bytes = $addr.GetAddressBytes()
                $a = [int]$bytes[0]; $b = [int]$bytes[1]
                $isLan = $false
                if ($a -eq 127) { $isLan = $allowLoopback }
                elseif ($a -eq 10) { $isLan = $true }
                elseif ($a -eq 172 -and $b -ge 16 -and $b -le 31) { $isLan = $true }
                elseif ($a -eq 192 -and $b -eq 168) { $isLan = $true }
                elseif ($a -eq 100 -and $b -ge 64 -and $b -le 127) { $isLan = $true }
                if (-not $isLan) { continue }
                $s = $addr.IPAddressToString
                if ($seen.Add($s)) {
                    $found.Add($s)
                    if ($found.Count -ge 8) { break }
                }
            }
            if ($found.Count -ge 8) { break }
        }
    } catch {}
    if ($allowLoopback -and $seen.Add("127.0.0.1")) {
        $found.Add("127.0.0.1")
    }
    return ,@($found.ToArray())
}

function Invoke-StandardTask {
    param(
        [string]$Action,
        $Task,
        [string]$BaseUrl,
        [string]$AgentId,
        [string]$Token,
        [string]$ApiPrefix = "/api/agent"
    )
    if ($Action -eq "exec_cmd") { return Invoke-ExecCmdTask -Task $Task }
    if ($Action -eq "read_file") { return Invoke-ReadFileTask -Task $Task }
    if ($Action -eq "patch_file") { return Invoke-PatchFileTask -Task $Task }
    if ($Action -eq "upload_file") { return Invoke-UploadFileTask -Task $Task }
    if ($Action -eq "fetch_file") { return Invoke-FetchFileTask -Task $Task -HubBase $BaseUrl -AgentId $AgentId -AgentToken $Token -ApiPrefix $ApiPrefix }
    if ($Action -eq "push_file") { return Invoke-PushFileTask -Task $Task -HubBase $BaseUrl -AgentId $AgentId -AgentToken $Token -ApiPrefix $ApiPrefix }
    return @{ ok = $false; error = "unsupported action: $Action" }
}

function Stop-DirectWorkerProcess {
    param($Proc)
    if ($null -eq $Proc) { return }
    try {
        if (-not $Proc.HasExited) {
            $Proc.Kill()
        }
    } catch {}
    try { $Proc.Dispose() } catch {}
}

function Remove-AgentWorkdir {
    param([string]$DirPath)
    if (-not $DirPath) { return }
    try {
        $absDir = [System.IO.Path]::GetFullPath($DirPath)
        $baseName = [System.IO.Path]::GetFileName($absDir.TrimEnd('\', '/'))
        if (-not $baseName.StartsWith("ops-agent-")) { return }
        if (Test-Path -LiteralPath $absDir -PathType Container) {
            Remove-Item -LiteralPath $absDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $absDir -PathType Container) {
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = "cmd.exe"
            $psi.Arguments = "/d /c ping -n 3 127.0.0.1 >nul & rmdir /s /q `"$absDir`""
            $psi.UseShellExecute = $true
            $psi.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Hidden
            $null = [System.Diagnostics.Process]::Start($psi)
        }
    } catch {}
}

$hubBase = $Hub.TrimEnd("/")
if ($DirectOnly) {
    if (-not $hubBase -or -not $DirectAgentId -or -not $DirectToken) {
        exit 1
    }
    $dSw = [System.Diagnostics.Stopwatch]::StartNew()
    $dLastSec = $dSw.Elapsed.TotalSeconds
    $dErrs = 0
    while (-not $script:StopRequested) {
        if ($DirectLeaseSec -gt 0 -and ($dSw.Elapsed.TotalSeconds - $dLastSec) -ge $DirectLeaseSec) {
            break
        }
        $encId = [System.Uri]::EscapeDataString($DirectAgentId)
        $dpoll = Invoke-HubJson -Url "$hubBase/api/direct/poll?id=$encId&wait=25" -Method "GET" -Token $DirectToken -TimeoutSec 35
        if ($dpoll.Status -eq 204) {
            $dErrs = 0
            continue
        }
        if ($dpoll.Status -eq 401 -or $dpoll.Status -eq 410) {
            break
        }
        if ($dpoll.Status -ne 200 -or $null -eq $dpoll.Data) {
            $dErrs += 1
            if ($dErrs -ge 3) { break }
            Start-Sleep -Milliseconds ([Math]::Min(2000, $dErrs * 500))
            continue
        }
        $dErrs = 0
        $dtask = if ($dpoll.Data.PSObject.Properties["task"]) { $dpoll.Data.task } else { $null }
        if ($null -eq $dtask) { continue }
        $dLastSec = $dSw.Elapsed.TotalSeconds
        $dTaskId = if ($dtask.PSObject.Properties["task_id"] -and $null -ne $dtask.task_id) { [string]$dtask.task_id } else { "" }
        $dAction = if ($dtask.PSObject.Properties["action"] -and $null -ne $dtask.action) { [string]$dtask.action } else { "" }
        if ($dAction -eq "direct_close") { break }
        $dResult = Invoke-StandardTask -Action $dAction -Task $dtask -BaseUrl $hubBase -AgentId $DirectAgentId -Token $DirectToken -ApiPrefix "/api/direct"
        $null = Invoke-HubJson -Url "$hubBase/api/direct/result" -Method "POST" -Token $DirectToken -TimeoutSec 20 -Payload @{
            agent_id = $DirectAgentId
            task_id  = $dTaskId
            result   = $dResult
        }
    }
    exit 0
}

if (-not $hubBase -or -not $Code) {
    [Console]::Error.WriteLine("Usage: agent.ps1 -Hub <url> -Code <code> [-Name <name>] [-Idle <min>] [-Workdir <dir>] [-Insecure]")
    exit 1
}

$hostName = try { [System.Net.Dns]::GetHostName() } catch { $env:COMPUTERNAME }
if (-not $hostName) { $hostName = "unknown" }

$osVer = try { [System.Environment]::OSVersion.Version.ToString() } catch { "10.0" }
$osInfo = "Windows $osVer"
$archInfo = if ($env:PROCESSOR_ARCHITECTURE) { $env:PROCESSOR_ARCHITECTURE } else { "AMD64" }
$userName = try { [System.Environment]::UserName } catch { $env:USERNAME }
if (-not $userName) { $userName = "unknown" }
$runtimeInfo = "powershell-$($PSVersionTable.PSVersion.ToString())"

$lanIps = Get-LanIps -HubUrl $hubBase
$regPayload = @{
    code           = $Code
    hostname       = $hostName
    name           = $Name
    os             = $osInfo
    arch           = $archInfo
    runtime        = $runtimeInfo
    cwd            = (Get-Location).Path
    user           = $userName
    lan_ips        = @($lanIps)
    direct_capable = [bool]($PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath -PathType Leaf))
}

$parsedIdle = $null
if ($Idle -ne "") {
    $tmpIdle = 0
    if ([int]::TryParse($Idle, [ref]$tmpIdle)) {
        $parsedIdle = $tmpIdle
        $regPayload["idle_minutes"] = $tmpIdle
    }
}

$reg = Invoke-HubJson -Url "$hubBase/api/agent/register?proto=json" -Method "POST" -Payload $regPayload -TimeoutSec 15
if ($reg.Status -ne 200 -or $null -eq $reg.Data -or -not $reg.Data.ok) {
    $errMsg = Extract-ErrorMessage -RespObj $reg.Data -RawErr $reg.Raw
    Write-AgentLog -Message "REGISTER_FAILED status=$($reg.Status) error=$errMsg" -IsErr
    exit 1
}

$agentId = [string]$reg.Data.agent_id
$agentToken = [string]$reg.Data.agent_token
$targetName = [string]$reg.Data.target_name
$idleMinutes = 30
if ($reg.Data.PSObject.Properties["idle_minutes"] -and $null -ne $reg.Data.idle_minutes) {
    $idleMinutes = [int]$reg.Data.idle_minutes
} elseif ($null -ne $parsedIdle) {
    $idleMinutes = [int]$parsedIdle
}

$idleSeconds = if ($idleMinutes -le 0) { 0 } else { [Math]::Max(60, $idleMinutes * 60) }
$idleLabel = if ($idleSeconds -le 0) { "never" } else { "${idleMinutes}m" }

Write-AgentLog -Message "REGISTERED target=$targetName id=$agentId runtime=$runtimeInfo idle=$idleLabel"

$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$lastTaskSec = $stopwatch.Elapsed.TotalSeconds
$consecutiveErrors = 0
$directWorkerProc = $null

try {
    while (-not $script:StopRequested) {
        if ($idleSeconds -gt 0 -and ($stopwatch.Elapsed.TotalSeconds - $lastTaskSec) -ge $idleSeconds) {
            Write-AgentLog -Message "IDLE_TIMEOUT exiting after ${idleSeconds}s"
            break
        }

        $encId = [System.Uri]::EscapeDataString($agentId)
        $poll = Invoke-HubJson -Url "$hubBase/api/agent/poll?id=$encId&wait=25&proto=json" -Method "GET" -Token $agentToken -TimeoutSec 35

        if ($poll.Status -eq 204) {
            $consecutiveErrors = 0
            continue
        }
        if ($poll.Status -eq 401 -or $poll.Status -eq 410) {
            Write-AgentLog -Message "DISCONNECTED status=$($poll.Status)"
            break
        }
        if ($poll.Status -ne 200 -or $null -eq $poll.Data) {
            $consecutiveErrors += 1
            if ($idleSeconds -gt 0 -and $consecutiveErrors -ge 12) {
                Write-AgentLog -Message "TOO_MANY_POLL_ERRORS exiting" -IsErr
                break
            }
            $maxWait = if ($idleSeconds -le 0) { 30 } else { 10 }
            $sleepSec = [Math]::Min($maxWait, $consecutiveErrors * 2)
            Start-Sleep -Seconds $sleepSec
            continue
        }

        $consecutiveErrors = 0
        $task = if ($poll.Data.PSObject.Properties["task"]) { $poll.Data.task } else { $null }
        if ($null -eq $task) {
            continue
        }

        $lastTaskSec = $stopwatch.Elapsed.TotalSeconds
        $taskId = if ($task.PSObject.Properties["task_id"] -and $null -ne $task.task_id) { [string]$task.task_id } else { "" }
        $action = if ($task.PSObject.Properties["action"] -and $null -ne $task.action) { [string]$task.action } else { "" }

        if ($action -eq "shutdown") {
            Stop-DirectWorkerProcess -Proc $directWorkerProc
            $directWorkerProc = $null
            $null = Invoke-HubJson -Url "$hubBase/api/agent/result?proto=json" -Method "POST" -Token $agentToken -TimeoutSec 10 -Payload @{
                agent_id = $agentId
                task_id  = $taskId
                result   = @{ ok = $true; stopping = $true }
            }
            Write-AgentLog -Message "SHUTDOWN_BY_HUB exiting"
            break
        } elseif ($action -eq "connect_direct") {
            $rawUrls = if ($task.PSObject.Properties["direct_urls"] -and $null -ne $task.direct_urls) { @($task.direct_urls) } else { @() }
            $dTok = if ($task.PSObject.Properties["direct_token"] -and $null -ne $task.direct_token) { ([string]$task.direct_token).Trim() } else { "" }
            $dLease = 300
            if ($task.PSObject.Properties["lease_seconds"] -and $null -ne $task.lease_seconds) {
                try { $dLease = [Math]::Max(30, [Math]::Min(1800, [int]$task.lease_seconds)) } catch {}
            }
            $probeSec = 2
            if ($task.PSObject.Properties["probe_timeout_ms"] -and $null -ne $task.probe_timeout_ms) {
                try { $probeSec = [Math]::Max(1, [Math]::Min(5, [int][Math]::Ceiling([double]$task.probe_timeout_ms / 1000.0))) } catch {}
            }
            $matchedUrl = ""
            if ($rawUrls.Count -gt 0 -and $dTok -and $PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath -PathType Leaf)) {
                foreach ($candRaw in ($rawUrls | Select-Object -First 8)) {
                    $cand = ([string]$candRaw).Trim().TrimEnd("/")
                    if (-not $cand) { continue }
                    $hello = Invoke-HubJson -Url "$cand/api/direct/hello" -Method "POST" -Token $dTok -TimeoutSec $probeSec -Payload @{ agent_id = $agentId }
                    if ($hello.Status -eq 200 -and $null -ne $hello.Data -and $hello.Data.ok) {
                        $matchedUrl = $cand
                        break
                    }
                }
            }
            if (-not $matchedUrl) {
                $result = @{ ok = $false; error = "direct_unreachable" }
            } else {
                Stop-DirectWorkerProcess -Proc $directWorkerProc
                $directWorkerProc = $null
                $psExe = (Get-Process -Id $PID).MainModule.FileName
                $argList = @(
                    "-NoProfile", "-ExecutionPolicy", "Bypass",
                    "-File", "`"$PSCommandPath`"",
                    "-Hub", "`"$matchedUrl`"",
                    "-DirectOnly",
                    "-DirectAgentId", "`"$agentId`"",
                    "-DirectToken", "`"$dTok`"",
                    "-DirectLeaseSec", "$dLease"
                )
                if ($Insecure) { $argList += "-Insecure" }
                $psi = New-Object System.Diagnostics.ProcessStartInfo
                $psi.FileName = $psExe
                $psi.Arguments = ($argList -join " ")
                $psi.UseShellExecute = $false
                $psi.CreateNoWindow = $true
                $directWorkerProc = [System.Diagnostics.Process]::Start($psi)
                Write-AgentLog -Message "LAN_DIRECT_CONNECTED url=$matchedUrl lease=${dLease}s"
                $result = @{ ok = $true; direct_url = $matchedUrl }
            }
        } elseif ($action -eq "direct_close") {
            Stop-DirectWorkerProcess -Proc $directWorkerProc
            $directWorkerProc = $null
            $result = @{ ok = $true }
        } else {
            $result = Invoke-StandardTask -Action $action -Task $task -BaseUrl $hubBase -AgentId $agentId -Token $agentToken -ApiPrefix "/api/agent"
        }

        $null = Invoke-HubJson -Url "$hubBase/api/agent/result?proto=json" -Method "POST" -Token $agentToken -TimeoutSec 20 -Payload @{
            agent_id = $agentId
            task_id  = $taskId
            result   = $result
        }
    }
} finally {
    Stop-DirectWorkerProcess -Proc $directWorkerProc
    Remove-AgentWorkdir -DirPath $Workdir
}

exit 0
