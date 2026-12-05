param([Parameter(Mandatory)][string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
$dir = (New-Item -Path $OutputDirectory -ItemType Directory -ErrorAction Stop).FullName
$module = Import-Module (Join-Path $PSScriptRoot 'SysmonExportV2.psm1') -Force -PassThru
& $module {
    param($dir)
    # Use one already existing local System E1. No Sysmon fixture or live VM is required.
    $event = Get-WinEvent -FilterHashtable @{LogName='System'; Id=1} -MaxEvents 1
    $id = [long]$event.RecordId
    $info = [Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.GetLogInformation(
        'System', [Diagnostics.Eventing.Reader.PathType]::LogName)
    $bookmark = @{computer=$env:COMPUTERNAME; channel='System'; last_record_id=$id-1
        log_created_at_utc=$info.CreationTime.ToUniversalTime().ToString('o')} | ConvertTo-Json
    $source = Join-Path $dir 'source'
    $proof = Invoke-EventRangeSource $null $bookmark $id 'System' $source
    $copy = (New-Item (Join-Path $dir 'copy') -ItemType Directory).FullName
    Copy-Item -LiteralPath (Join-Path $source 'events.evtx') -Destination $copy
    $manifest = Get-Content -Raw -LiteralPath (Complete-EventRangeExport $copy $proof) | ConvertFrom-Json
    if ($proof.source_record_count -ne 1 -or $manifest.files.Count -ne 2 -or
        -not $manifest.evtx_xml_verified_on_controller) { throw 'Native round-trip failed' }

    function Expect-Failure([scriptblock]$Action, [string]$Reason) {
        try { & $Action | Out-Null } catch {
            if ($_.Exception.Message -like $Reason) { return }
            throw
        }
        throw "Expected failure: $Reason"
    }
    $originalDigest = (Get-FileHash (Join-Path $copy 'source-manifest.json')).Hash
    Expect-Failure { Complete-EventRangeExport $copy $proof } '*'
    if ((Get-FileHash (Join-Path $copy 'source-manifest.json')).Hash -ne $originalDigest) {
        throw 'Existing manifest was changed'
    }
    Expect-Failure { Get-EventRangeExport $bookmark ($id-1) System $source } '*Invalid end record*'
    Expect-Failure { Get-EventRangeExport $bookmark $id Other $source } '*does not identify*'
    $changed = Join-Path $dir 'changed'
    New-Item $changed -ItemType Directory | Out-Null
    [IO.File]::WriteAllBytes((Join-Path $changed 'events.evtx'), [byte[]](0,1))
    Expect-Failure { Complete-EventRangeExport $changed $proof } '*transfer mismatch*'
    $mismatch = (New-Item (Join-Path $dir 'mismatch') -ItemType Directory).FullName
    Copy-Item -LiteralPath (Join-Path $copy 'events.evtx') -Destination $mismatch
    $proof.records.PSObject.Properties[[string]$id].Value = 'invalid'
    Expect-Failure { Complete-EventRangeExport $mismatch $proof } '*rendering differs*'
    if (Test-Path (Join-Path $mismatch 'source-manifest.json')) { throw 'Published incomplete evidence' }
    [ordered]@{shell=$PSVersionTable.PSVersion.ToString();source='controller:System';record_id=$id
        checks=@('native-EVTX-and-XML','no-overwrite','empty-range','wrong-channel','transfer-hash','rendering-hash')
        passed=$true;remote_winrm_tested=$false;r32_native_recovered=$false;training_ready=$false
    } | ConvertTo-Json | Out-File -LiteralPath (Join-Path $dir 'test-result.json') -Encoding utf8 -NoClobber
} $dir
