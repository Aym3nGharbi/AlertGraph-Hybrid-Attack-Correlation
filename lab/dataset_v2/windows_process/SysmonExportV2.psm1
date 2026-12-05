# Windows PowerShell 5.1. Read a bounded range from an existing journal.
# This function is sent to the guest as a script block; keep it self-contained.
function Get-EventRangeExport {
    param([string]$BookmarkJson, [long]$EndRecordId, [string]$Channel, [string]$Directory)
    $ErrorActionPreference = 'Stop'
    $before = ConvertFrom-Json -InputObject $BookmarkJson
    $begin = [long]$before.last_record_id
    if ($begin -lt 1 -or $before.channel -cne $Channel -or $before.computer -ine $env:COMPUTERNAME) {
        throw 'Bookmark does not identify this computer and channel'
    }
    $session = [Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession
    $pathType = [Diagnostics.Eventing.Reader.PathType]::LogName
    $timestamp = [DateTimeOffset]::Parse($before.log_created_at_utc).UtcDateTime
    function Assert-Retention {
        $info = $session.GetLogInformation($Channel, $pathType)
        $oldest = Get-WinEvent -LogName $Channel -MaxEvents 1 -Oldest
        if ($info.CreationTime.ToUniversalTime() -ne $timestamp -or $oldest.RecordId -gt $begin + 1) {
            throw 'Journal reset or possible loss of records'
        }
    }
    Assert-Retention
    $last = Get-WinEvent -LogName $Channel -MaxEvents 1
    if ($EndRecordId -le $begin -or $EndRecordId -gt $last.RecordId) { throw 'Invalid end record' }
    $query = "*[System[(EventRecordID > $begin) and (EventRecordID <= $EndRecordId) and (EventID=1 or EventID=11)]]"
    $events = @(Get-WinEvent -LogName $Channel -FilterXPath $query -MaxEvents 2001)
    if ($events.Count -gt 2000) { throw 'Event count exceeds 2000' }
    $hash = [Security.Cryptography.SHA256]::Create()
    $records = @{}
    try {
        foreach ($event in $events) {
            $id = [string]$event.RecordId
            if ($records.ContainsKey($id)) { throw 'Duplicate source record' }
            $bytes = [Text.Encoding]::UTF8.GetBytes($event.ToXml())
            $records[$id] = [BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
        }
    } finally { $hash.Dispose() }
    New-Item -Path $Directory -ItemType Directory -ErrorAction Stop | Out-Null
    $path = Join-Path $Directory 'events.evtx'
    $session.ExportLog($Channel, $pathType, $query, $path)
    Assert-Retention
    $length = (Get-Item -LiteralPath $path).Length
    if ($length -le 0 -or $length -gt 10MB) { throw 'EVTX outside size limit' }
    [ordered]@{
        channel = $Channel; computer = $env:COMPUTERNAME; lower_exclusive = $begin
        upper_inclusive = $EndRecordId; source_record_count = $events.Count; records = $records
        evtx_bytes = $length; evtx_sha256 = (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant()
        collected_utc = [DateTime]::UtcNow.ToString('o')
    } | ConvertTo-Json -Depth 5 -Compress
}

function Complete-EventRangeExport {
    param([string]$Directory, [object]$Proof)
    $ErrorActionPreference = 'Stop'
    $evtx = Join-Path $Directory 'events.evtx'
    if ((Get-Item -LiteralPath $evtx).Length -ne $Proof.evtx_bytes -or
        (Get-FileHash -LiteralPath $evtx).Hash -ine $Proof.evtx_sha256) { throw 'EVTX transfer mismatch' }
    $events = @(Get-WinEvent -Path $evtx -Oldest)
    $expected = $Proof.records.PSObject.Properties
    if ($events.Count -ne $Proof.source_record_count -or $events.Count -ne @($expected).Count) {
        throw 'EVTX record count mismatch'
    }
    $seen = @{}
    $files = @(foreach ($event in $events) {
        $id = [string]$event.RecordId
        $entry = $expected[$id]
        if ($null -eq $entry -or $seen.ContainsKey($id)) { throw 'Unexpected or duplicate EVTX record' }
        $seen[$id] = $true
        $name = 'event-' + $id + '.xml'
        $xml = Join-Path $Directory $name
        $bytes = [Text.Encoding]::UTF8.GetBytes($event.ToXml())
        $stream = [IO.File]::Open($xml, [IO.FileMode]::CreateNew)
        try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
        $digest = (Get-FileHash -LiteralPath $xml).Hash.ToLowerInvariant()
        if ($digest -cne $entry.Value) { throw 'EVTX XML rendering differs from source journal' }
        @{path=$name; kind='event-xml-rendering'; record_id=$id; bytes=$bytes.Length; sha256=$digest}
    })
    $files += @{path='events.evtx'; kind='evtx-export'; bytes=$Proof.evtx_bytes; sha256=$Proof.evtx_sha256}
    $manifest = [ordered]@{
        complete=$true; evtx_xml_verified_on_controller=$true; files=$files; range=$Proof
        training_ready=$false
    }
    $path = Join-Path $Directory 'source-manifest.json'
    $data = [Text.Encoding]::UTF8.GetBytes(($manifest | ConvertTo-Json -Depth 8))
    $stream = [IO.File]::Open($path, [IO.FileMode]::CreateNew)
    try { $stream.Write($data, 0, $data.Length) } finally { $stream.Dispose() }
    $path
}

# Use the identical argument binding for the real session and the local native test.
function Invoke-EventRangeSource {
    param($Session, [string]$Bookmark, [long]$EndRecordId, [string]$Channel, [string]$RemoteDirectory)
    $options = @{}
    if ($null -ne $Session) { $options.Session = $Session }
    $arguments = @($Bookmark, $EndRecordId, $Channel, $RemoteDirectory)
    Invoke-Command @options -ScriptBlock ${function:Get-EventRangeExport} -ArgumentList $arguments |
        ConvertFrom-Json
}

function Export-SysmonRange {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Management.Automation.Runspaces.PSSession]$Session,
        [Parameter(Mandatory)][string]$BookmarkPath,
        [Parameter(Mandatory)][long]$EndRecordId,
        [Parameter(Mandatory)][string]$OutputDirectory
    )
    $ErrorActionPreference = 'Stop'
    $bookmark = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $BookmarkPath).Path)
    $channel = 'Microsoft-Windows-Sysmon/Operational'
    if (($bookmark | ConvertFrom-Json).channel -cne $channel) { throw 'Expected a Sysmon bookmark' }
    $dir = (New-Item -Path $OutputDirectory -ItemType Directory -ErrorAction Stop).FullName
    $remoteDir = 'C:\AlertGraph-Lab\WindowsProcessPilot\export-' + [Guid]::NewGuid().ToString('N')
    $proof = Invoke-EventRangeSource $Session $bookmark $EndRecordId $channel $remoteDir
    Copy-Item -FromSession $Session -LiteralPath (Join-Path $remoteDir 'events.evtx') -Destination $dir
    Complete-EventRangeExport -Directory $dir -Proof $proof
}
Export-ModuleMember -Function Export-SysmonRange
