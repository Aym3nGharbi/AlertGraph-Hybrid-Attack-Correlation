function Read-NativeText([byte[]]$Bytes) {
    $offset = 0
    $encoding = [Text.UTF8Encoding]::new($false, $true)
    $name = 'utf-8'
    if ($Bytes.Length -ge 4 -and
        (($Bytes[0] -eq 0xff -and $Bytes[1] -eq 0xfe -and $Bytes[2] -eq 0 -and $Bytes[3] -eq 0) -or
         ($Bytes[0] -eq 0 -and $Bytes[1] -eq 0 -and $Bytes[2] -eq 0xfe -and $Bytes[3] -eq 0xff))) {
        throw 'UTF-32 is not a supported native stream encoding'
    }
    if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xff -and $Bytes[1] -eq 0xfe) {
        $encoding = [Text.UnicodeEncoding]::new($false, $true, $true)
        $name = 'utf-16le-bom'
        $offset = 2
    } elseif ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xef -and $Bytes[1] -eq 0xbb -and $Bytes[2] -eq 0xbf) {
        $name = 'utf-8-bom'
        $offset = 3
    } elseif ([Array]::IndexOf($Bytes, [byte]0) -ge 0) {
        # The observed Sysmon pipe begins with an ASCII banner encoded as UTF-16LE.
        $validPrefix = $Bytes.Length -ge 32 -and $Bytes.Length % 2 -eq 0
        for ($i = 0; $validPrefix -and $i -lt 32; $i += 2) {
            $value = $Bytes[$i]
            $validPrefix = $Bytes[$i + 1] -eq 0 -and
                ($value -in @(9, 10, 13) -or ($value -ge 32 -and $value -le 126))
        }
        if (-not $validPrefix) { throw 'Unrecognized native stream containing NUL bytes' }
        $encoding = [Text.UnicodeEncoding]::new($false, $false, $true)
        $name = 'utf-16le-no-bom'
    }
    $text = $encoding.GetString($Bytes, $offset, $Bytes.Length - $offset)
    if ($text.IndexOf([char]0) -ge 0) { throw 'Unexpected NUL after native stream decoding' }
    [pscustomobject]@{ encoding = $name; text = $text }
}

function ConvertFrom-NativeBytes([int]$Code, [byte[]]$StdoutBytes, [byte[]]$StderrBytes) {
    $stdout = $null
    $stderr = $null
    $decodeErrors = @()
    try { $stdout = Read-NativeText $StdoutBytes } catch { $decodeErrors += "stdout: $($_.Exception.Message)" }
    try { $stderr = Read-NativeText $StderrBytes } catch { $decodeErrors += "stderr: $($_.Exception.Message)" }
    $stdoutText = if ($null -ne $stdout) { $stdout.text } else { '' }
    $stderrText = if ($null -ne $stderr) { $stderr.text } else { '' }
    [pscustomobject]@{
        code = $Code
        stdout = $stdoutText
        stderr = $stderrText
        stdout_encoding = if ($null -ne $stdout) { $stdout.encoding } else { $null }
        stderr_encoding = if ($null -ne $stderr) { $stderr.encoding } else { $null }
        stdout_base64 = [Convert]::ToBase64String($StdoutBytes)
        stderr_base64 = [Convert]::ToBase64String($StderrBytes)
        decode_error = $decodeErrors -join '; '
        output = [regex]::Split($stdoutText + [Environment]::NewLine + $stderrText, '\r\n|\n|\r')
    }
}

function Invoke-NativeCapture([string]$FilePath, [string]$ArgumentLine) {
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $FilePath
    $info.Arguments = $ArgumentLine
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true

    $stdoutBuffer = New-Object IO.MemoryStream
    $stderrBuffer = New-Object IO.MemoryStream
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $info
    try {
        if (-not $process.Start()) { throw "Could not start native process: $FilePath" }
        # Drain both pipes concurrently, including on Windows PowerShell 5.1.
        $outRead = $process.StandardOutput.BaseStream.CopyToAsync($stdoutBuffer)
        $errRead = $process.StandardError.BaseStream.CopyToAsync($stderrBuffer)
        $process.WaitForExit()
        $null = $outRead.GetAwaiter().GetResult()
        $null = $errRead.GetAwaiter().GetResult()
        ConvertFrom-NativeBytes $process.ExitCode ($stdoutBuffer.ToArray()) ($stderrBuffer.ToArray())
    } finally {
        $process.Dispose()
        $stdoutBuffer.Dispose()
        $stderrBuffer.Dispose()
    }
}

function Get-SysmonResult([string[]]$Arguments) {
    if ($Arguments.Count -eq 1 -and $Arguments[0] -cin @('-c', '-s')) {
        return Invoke-NativeCapture $exe $Arguments[0]
    }
    if ($Arguments.Count -eq 2 -and $Arguments[0] -ceq '-c') {
        $xml = $Arguments[1]
        if (-not [IO.Path]::IsPathRooted($xml) -or $xml -match '["\r\n\x00]' -or
            [IO.Path]::GetExtension($xml) -ine '.xml') {
            throw 'Invalid Sysmon configuration path'
        }
        return Invoke-NativeCapture $exe ('-c "{0}"' -f $xml)
    }
    throw 'Unexpected Sysmon arguments'
}

function Get-ConfigHash($Result) {
    if ($Result.code -ne 0) {
        throw ('Native Sysmon configuration read failed, return code {0}' -f $Result.code)
    }
    if ($Result.PSObject.Properties['decode_error'] -and $Result.decode_error) {
        throw "Sysmon capture decoding failed: $($Result.decode_error)"
    }
    $heading = '^[ \t]*(?:-[ \t]+)?config(?:uration)?[ \t]+hash[ \t]*:'
    $lines = @($Result.output | Where-Object { $_ -match $heading })
    if ($lines.Count -ne 1) {
        throw ('Expected exactly one native configuration hash line, found {0}' -f $lines.Count)
    }
    $match = [regex]::Match($lines[0], '(?i)' + $heading + '[ \t]*SHA256=([0-9a-f]{64})[ \t]*$')
    if (-not $match.Success) {
        throw 'Native configuration hash is not an exact SHA-256'
    }
    $match.Groups[1].Value.ToUpperInvariant()
}

function Assert-ActiveConfigHash($Result, [string]$ExpectedHash, [string]$Receipt) {
    try {
        $actual = Get-ConfigHash $Result
    } catch {
        throw ('{0}. Receipt: {1}' -f $_.Exception.Message, $Receipt)
    }
    if ($actual -cne $ExpectedHash) {
        throw "Unexpected active profile $actual. Receipt: $Receipt"
    }
    $actual
}
