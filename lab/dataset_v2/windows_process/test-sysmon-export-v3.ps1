param([Parameter(Mandatory)][string]$OutputDirectory)
$ErrorActionPreference='Stop'
$root=(New-Item -Path $OutputDirectory -ItemType Directory -ErrorAction Stop).FullName
$mod=Import-Module (Join-Path $PSScriptRoot 'SysmonExportV3.psm1') -Force -PassThru
function global:Get-FileHash {throw 'Unexpected dependency on Get-FileHash'}
& $mod {
    param($root)
    $event=Get-WinEvent -FilterHashtable @{LogName='System';Id=1} -MaxEvents 1
    $session=[Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession
    $info=$session.GetLogInformation('System',[Diagnostics.Eventing.Reader.PathType]::LogName)
    $id=[long]$event.RecordId
    $bookmark=@{last_record_id=$id-1;computer=$env:COMPUTERNAME;channel='System'
                log_created_at_utc=$info.CreationTime.ToUniversalTime().ToString('o')}|ConvertTo-Json
    $source=Join-Path $root 'source'
    $arguments=@($bookmark,$id,'System',$source)
    $proof=Invoke-Command -ScriptBlock ${function:Read-AlertGraphEvtxRange} -ArgumentList $arguments | ConvertFrom-Json
    function Test-Copy([string]$Name) {
        $dir=(New-Item -Path (Join-Path $root $Name) -ItemType Directory).FullName
        Copy-Item -LiteralPath (Join-Path $source 'events.evtx') -Destination $dir
        return $dir
    }
    function Assert-Rejected([scriptblock]$Action,[string]$Pattern) {
        try { & $Action | Out-Null } catch {
            if($_.Exception.Message -like $Pattern){return}
            throw
        }
        throw 'Expected rejection missing'
    }
    $copy=Test-Copy 'valid'
    $manifestPath=Complete-AlertGraphEvtxRange $copy $proof
    $manifest=Get-Content -Raw -LiteralPath $manifestPath|ConvertFrom-Json
    if($manifest.files.Count -ne 2 -or -not $manifest.evtx_xml_verified_on_controller){throw 'Native round trip failed'}
    $original=[IO.File]::ReadAllText($manifestPath)
    Assert-Rejected {Complete-AlertGraphEvtxRange $copy $proof} '*'
    if($original -cne [IO.File]::ReadAllText($manifestPath)){throw 'Manifest overwritten'}
    $tampered=Test-Copy 'tampered'
    $evtx=Join-Path $tampered 'events.evtx'
    $bytes=[IO.File]::ReadAllBytes($evtx)
    $bytes[-1]=$bytes[-1] -bxor 1
    [IO.File]::WriteAllBytes($evtx,$bytes)
    Assert-Rejected {Complete-AlertGraphEvtxRange $tampered $proof} '*EVTX transfer mismatch*'
    $wrong=Test-Copy 'contradiction'
    $proof.records.PSObject.Properties[[string]$id].Value='false'
    Assert-Rejected {Complete-AlertGraphEvtxRange $wrong $proof} '*XML rendering differs*'
    if(Test-Path (Join-Path $wrong 'source-manifest.json')){throw 'Incomplete manifest published'}
    $p=@{passed=$true;powerShell=$PSVersionTable.PSVersion.ToString();localHistoricalSystemRecord=$id
         checks=@('native source and file XML verified','Get-FileHash unavailable','same-size mutation rejected',
                  'XML mismatch rejected','no overwrite');remoteWinRMTested=$false}
    $p|ConvertTo-Json|Out-File -LiteralPath (Join-Path $root 'test-result.json') -Encoding utf8 -NoClobber
    $p|ConvertTo-Json -Compress
} $root
