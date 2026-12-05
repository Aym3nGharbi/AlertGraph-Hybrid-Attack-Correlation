# Source and controller validation depend only on .NET for the SHA-256 operations.
function Read-AlertGraphEvtxRange {
    param([string]$BookmarkJson,[long]$EndRecordId,[string]$Channel,[string]$Directory)
    $ErrorActionPreference='Stop'
    $bookmark=ConvertFrom-Json -InputObject $BookmarkJson
    $begin=[long]$bookmark.last_record_id
    if($begin -lt 1 -or $EndRecordId -le $begin -or $bookmark.channel -cne $Channel -or
       $bookmark.computer -ine $env:COMPUTERNAME){throw 'Invalid bookmark or range'}
    $type=[Diagnostics.Eventing.Reader.PathType]::LogName
    $session=[Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession
    $value=$bookmark.log_created_at_utc
    if($value -is [datetime] -or $value -is [datetimeoffset]) {
        $creation=([datetimeoffset]$value).UtcDateTime
    } else {
        $creation=[DateTimeOffset]::Parse($value,[Globalization.CultureInfo]::InvariantCulture).UtcDateTime
    }
    function Assert-RangeStillAvailable {
        $info=$session.GetLogInformation($Channel,$type)
        $oldest=[Diagnostics.Eventing.Reader.EventLogReader]::new($Channel)
        try {
            $old=$oldest.ReadEvent()
            if($null -eq $old){throw 'Source log empty'}
            try {
                if($info.CreationTime.ToUniversalTime() -ne $creation -or $old.RecordId -gt $begin+1){
                    throw 'Source continuity unverified'
                }
            } finally {$old.Dispose()}
        } finally {$oldest.Dispose()}
    }
    Assert-RangeStillAvailable
    $tailQuery=[Diagnostics.Eventing.Reader.EventLogQuery]::new($Channel,$type)
    $tailQuery.ReverseDirection=$true
    $tail=[Diagnostics.Eventing.Reader.EventLogReader]::new($tailQuery)
    try {
        $last=$tail.ReadEvent()
        if($null -eq $last){throw 'Missing end record'}
        try {if($last.RecordId -lt $EndRecordId){throw 'End record beyond journal'}} finally {$last.Dispose()}
    } finally {$tail.Dispose()}
    $query="*[System[(EventRecordID > $begin) and (EventRecordID <= $EndRecordId) and (EventID=1 or EventID=11)]]"
    $selection=[Diagnostics.Eventing.Reader.EventLogQuery]::new($Channel,$type,$query)
    $reader=[Diagnostics.Eventing.Reader.EventLogReader]::new($selection)
    $sha=[Security.Cryptography.SHA256]::Create()
    $records=@{}
    try {
        while($null -ne ($evt=$reader.ReadEvent())){
            try {
                $id=[string]$evt.RecordId
                if($records.Count -ge 2000 -or $records.ContainsKey($id)){throw 'Volume or uniqueness limit'}
                $bytes=[Text.Encoding]::UTF8.GetBytes($evt.ToXml())
                $records[$id]=[BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()
            } finally {$evt.Dispose()}
        }
        if(-not $records.Count){throw 'Empty source range'}
        New-Item -ItemType Directory -Path $Directory -ErrorAction Stop | Out-Null
        $file=Join-Path $Directory 'events.evtx'
        $session.ExportLog($Channel,$type,$query,$file)
        Assert-RangeStillAvailable
        $stream=[IO.File]::OpenRead($file)
        try {
            $size=$stream.Length
            if($size -lt 1 -or $size -gt 10MB){throw 'EVTX outside size limit'}
            $digest=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant()
        } finally {$stream.Dispose()}
        [ordered]@{channel=$Channel;computer=$env:COMPUTERNAME;lower_exclusive=$begin;upper_inclusive=$EndRecordId
            source_record_count=$records.Count;records=$records;evtx_bytes=$size;evtx_sha256=$digest
            collected_utc=[datetime]::UtcNow.ToString('o')} | ConvertTo-Json -Depth 5 -Compress
    } finally {$reader.Dispose();$sha.Dispose()}
}

function Complete-AlertGraphEvtxRange {
    param([string]$Directory,[object]$Proof)
    $ErrorActionPreference='Stop'
    $file=Join-Path $Directory 'events.evtx'
    $sha=[Security.Cryptography.SHA256]::Create()
    try {
        $stream=[IO.File]::OpenRead($file)
        try {
            $size=$stream.Length
            $digest=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant()
            if($size -ne $Proof.evtx_bytes -or $digest -cne $Proof.evtx_sha256){throw 'EVTX transfer mismatch'}
        } finally {$stream.Dispose()}
        $properties=$Proof.records.PSObject.Properties
        $verified=@{}
        $reader=[Diagnostics.Eventing.Reader.EventLogReader]::new($file,[Diagnostics.Eventing.Reader.PathType]::FilePath)
        try {
            while($null -ne ($evt=$reader.ReadEvent())){
                try {
                    $id=[string]$evt.RecordId
                    $entry=$properties[$id]
                    if($null -eq $entry -or $verified.ContainsKey($id)){throw 'Unexpected or duplicate EVTX record'}
                    $bytes=[Text.Encoding]::UTF8.GetBytes($evt.ToXml())
                    $hash=[BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()
                    if($hash -cne $entry.Value){throw 'EVTX XML rendering differs from source journal'}
                    $verified[$id]=[pscustomobject]@{bytes=$bytes;sha256=$hash}
                } finally {$evt.Dispose()}
            }
        } finally {$reader.Dispose()}
        if($verified.Count -ne $Proof.source_record_count -or $verified.Count -ne @($properties).Count){
            throw 'EVTX record count mismatch'
        }
        $files=@(foreach($id in $verified.Keys | Sort-Object {[long]$_}){
            $entry=$verified[$id]
            $name="event-$id.xml"
            $xml=[IO.File]::Open((Join-Path $Directory $name),[IO.FileMode]::CreateNew)
            try {$xml.Write($entry.bytes,0,$entry.bytes.Length)} finally {$xml.Dispose()}
            @{path=$name;kind='event-xml-rendering';record_id=$id;bytes=$entry.bytes.Length;sha256=$entry.sha256}
        })
        $files+=@{path='events.evtx';kind='evtx-export';bytes=$size;sha256=$digest}
        $result=@{complete=$true;evtx_xml_verified_on_controller=$true;files=$files;range=$Proof;training_ready=$false}
        $path=Join-Path $Directory 'source-manifest.json'
        $bytes=[Text.Encoding]::UTF8.GetBytes(($result|ConvertTo-Json -Depth 8))
        $out=[IO.File]::Open($path,[IO.FileMode]::CreateNew)
        try {$out.Write($bytes,0,$bytes.Length)} finally {$out.Dispose()}
        $path
    } finally {$sha.Dispose()}
}

function Export-AlertGraphSysmonRange {
    [CmdletBinding()]
    param([Parameter(Mandatory)][System.Management.Automation.Runspaces.PSSession]$Session,
          [Parameter(Mandatory)][string]$BookmarkPath,[Parameter(Mandatory)][long]$EndRecordId,
          [Parameter(Mandatory)][string]$OutputDirectory)
    $ErrorActionPreference='Stop'
    $channel='Microsoft-Windows-Sysmon/Operational'
    $bookmark=[IO.File]::ReadAllText((Resolve-Path -LiteralPath $BookmarkPath).Path)
    if((ConvertFrom-Json -InputObject $bookmark).channel -cne $channel){throw 'Expected Sysmon bookmark'}
    $dir=(New-Item -Path $OutputDirectory -ItemType Directory -ErrorAction Stop).FullName
    $remote='C:\AlertGraph-Lab\WindowsProcessPilot\export-' + [Guid]::NewGuid().ToString('N')
    $arguments=@($bookmark,$EndRecordId,$channel,$remote)
    $proof=Invoke-Command -Session $Session -ScriptBlock ${function:Read-AlertGraphEvtxRange} -ArgumentList $arguments | ConvertFrom-Json
    Copy-Item -FromSession $Session -LiteralPath (Join-Path $remote 'events.evtx') -Destination $dir
    Complete-AlertGraphEvtxRange -Directory $dir -Proof $proof
}
Export-ModuleMember -Function Export-AlertGraphSysmonRange, Complete-AlertGraphEvtxRange
