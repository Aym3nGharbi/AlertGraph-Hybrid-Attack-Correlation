$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'SysmonNative.ps1')

$known = 'A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1'
$other = 'B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2B2'
$testCount = 0

function Check([string]$Name, [scriptblock]$Test) {
    & $Test
    $script:testCount++
    Write-Output "PASS $Name"
}

function Expect-Error([scriptblock]$Test, [string]$Message) {
    try { $null = & $Test } catch {
        if ($_.Exception.Message -notlike "*$Message*") { throw }
        return
    }
    throw "Expected failure containing: $Message"
}

function Result([string[]]$Lines, [int]$Code = 0) {
    [pscustomobject]@{ code = $Code; output = $Lines }
}

Check 'real bullet format with surrounding native lines' {
    $r = Result @('Current configuration:', ' - Config file: .\sysmonconfig.xml', "- Config hash: SHA256=$known", '- FileCreate')
    if ((Assert-ActiveConfigHash $r $known 'test-receipt') -cne $known) { throw 'Wrong fingerprint' }
}
Check 'previous format without bullet and lowercase digest' {
    $r = Result @("  Configuration hash: sha256=$($known.ToLowerInvariant())")
    if ((Get-ConfigHash $r) -cne $known) { throw 'Wrong fingerprint' }
}
Check 'absent' {
    Expect-Error { Get-ConfigHash (Result @("comment - Config hash: SHA256=$known")) } 'found 0'
}
Check 'ambiguous distinct fingerprints' {
    Expect-Error { Get-ConfigHash (Result @("- Config hash: SHA256=$known", "- Config hash: SHA256=$other")) } 'found 2'
}
Check 'ambiguous duplicate line' {
    Expect-Error { Get-ConfigHash (Result @("- Config hash: SHA256=$known", "- Config hash: SHA256=$known")) } 'found 2'
}
Check 'malformed fingerprint' {
    Expect-Error { Get-ConfigHash (Result @("- Config hash: SHA256=$($known.Substring(1))Z")) } 'not an exact SHA-256'
}
Check 'valid fingerprint of unexpected profile' {
    Expect-Error { Assert-ActiveConfigHash (Result @("- Config hash: SHA256=$other")) $known 'test-receipt' } 'Unexpected active profile'
}
Check 'nonzero return with valid fingerprint' {
    Expect-Error { Get-ConfigHash (Result @("- Config hash: SHA256=$known") 5) } 'return code 5'
}
Check 'actual native stderr under Stop preference' {
    $command = '/d /c "echo stdout-marker & echo - Config hash: SHA256={0} 1>&2 & exit /b 0"' -f $known
    $r = Invoke-NativeCapture (Join-Path $env:windir 'System32\cmd.exe') $command
    if ($r.stdout -notlike '*stdout-marker*' -or $r.stderr -notlike '*Config hash*' -or
        (Assert-ActiveConfigHash $r $known 'test-receipt') -cne $known) { throw 'Bad native capture' }
}
Check 'actual native stdout, stderr and nonzero exit' {
    $command = '/d /c "echo - Config hash: SHA256={0} & echo stderr-marker 1>&2 & exit /b 37"' -f $known
    $r = Invoke-NativeCapture (Join-Path $env:windir 'System32\cmd.exe') $command
    if ($r.stdout -notlike '*Config hash*' -or $r.stderr -notlike '*stderr-marker*') { throw 'Bad native capture' }
    Expect-Error { Get-ConfigHash $r } 'return code 37'
}
Check 'both native pipes drained beyond normal buffer capacity' {
    $command = '/d /c "for /l %i in (1,1,4096) do @(echo stdout-marker & echo stderr-marker 1>&2)"'
    $r = Invoke-NativeCapture (Join-Path $env:windir 'System32\cmd.exe') $command
    if ($r.code -ne 0 -or ([regex]::Matches($r.stdout, 'stdout-marker')).Count -ne 4096 -or
        ([regex]::Matches($r.stderr, 'stderr-marker')).Count -ne 4096) { throw 'Truncated native output' }
}
Check 'configuration path passed as one quoted argument without a shell' {
    $exe = 'C:\Windows\Sysmon.exe'
    function Invoke-NativeCapture([string]$FilePath, [string]$ArgumentLine) {
        if ($FilePath -cne 'C:\Windows\Sysmon.exe' -or
            $ArgumentLine -cne '-c "C:\AlertGraph Lab & Tests\sysmon-filecreate.xml"') { throw 'Incorrect native arguments' }
    }
    Get-SysmonResult -Arguments @('-c', 'C:\AlertGraph Lab & Tests\sysmon-filecreate.xml')
}

"$testCount tests passed on Windows PowerShell $($PSVersionTable.PSVersion)"
