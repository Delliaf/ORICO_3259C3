# Read-only Windows System log export. No disk, firmware or device commands.
param([ValidateRange(1,30)][int]$Days = 7)
$ErrorActionPreference = 'Stop'
$end = [DateTime]::UtcNow
$start = $end.AddDays(-$Days)
$providers = [ordered]@{
    'disk' = @(7,11,51,153,157)
    'uaspstor' = @(129)
    'storahci' = @(129)
    'stornvme' = @(129)
    'iastora' = @(129)
    'iastorac' = @(129)
    'iastorvd' = @(129)
    'microsoft-windows-storport' = @(129)
    'ntfs' = @(55,98)
    'microsoft-windows-ntfs' = @(55,98)
}
$queries = @()
$events = @()
foreach ($p in $providers.Keys) {
    $rows = @()
    $status = 'no_events'
    try {
        $filter = @{ LogName='System'; ProviderName=$p; ID=$providers[$p]; StartTime=$start; EndTime=$end }
        $rows = @(Get-WinEvent -FilterHashtable $filter -MaxEvents 501 -ErrorAction Stop)
        $status = if ($rows.Count -gt 500) {'truncated'} elseif ($rows.Count -gt 0) {'ok'} else {'no_events'}
        $rows = @($rows | Select-Object -First 500)
        $batch = @()
        foreach ($e in $rows) {
            if ($e.ProviderName.ToLowerInvariant() -ne $p -or $providers[$p] -notcontains [int]$e.Id) {
                throw 'unexpected event provider/id'
            }
            $disk = $null
            $port = $null
            if ($null -eq $e.RecordId -or $e.RecordId -le 0 -or $null -eq $e.TimeCreated) {
                throw 'missing event record identity/time'
            }
            [xml]$xml = $e.ToXml()
            # Only explicitly named numeric labels; never parse localized messages or export XML.
            foreach ($d in $xml.SelectNodes("/*[local-name()='Event']/*[local-name()='EventData']/*[local-name()='Data']")) {
                if ($null -eq $d) { continue }
                $name = $d.GetAttribute('Name')
                $value = $d.InnerText
                if ($name -eq 'DiskNumber' -and $value -match '^\d{1,5}$' -and [int]$value -le 65535) {
                    $disk = [int]$value
                }
                if ($name -eq 'DeviceName' -and $value -match '^\\Device\\RaidPort(\d{1,5})$' -and [int]$Matches[1] -le 65535) {
                    $port = [int]$Matches[1]
                }
            }
            $batch += [ordered]@{
                provider=$p; event_id=[int]$e.Id; utc=$e.TimeCreated.ToUniversalTime().ToString('o')
                record_id=[long]$e.RecordId; disk_number=$disk; raid_port=$port
            }
        }
        $events += $batch
    } catch {
        $rows = @()
        $status = if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {'no_events'} else {'unavailable'}
    }
    $queries += [ordered]@{provider=$p; status=$status; event_count=$rows.Count}
}
$out = [ordered]@{
    schema='orico.diag.windows_storage.v1'
    window_start_utc=$start.ToString('o'); window_end_utc=$end.ToString('o')
    queries=@($queries); events=@($events)
}
$path = Join-Path $PWD ('ORICO_STORAGE_EVENTS_' + [DateTime]::UtcNow.ToString('yyyyMMdd_HHmmss_fff') + '_' + [Guid]::NewGuid().ToString('N').Substring(0,8) + '.json')
$json = $out | ConvertTo-Json -Depth 7
$fs = [System.IO.File]::Open($path,[System.IO.FileMode]::CreateNew,[System.IO.FileAccess]::Write)
try {
    $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($json)
    $fs.Write($bytes,0,$bytes.Length)
} finally { $fs.Dispose() }
Write-Host "Saved $path"
Write-Host 'Only selected event IDs, UTC times and numeric host labels. No raw messages or XML.'
