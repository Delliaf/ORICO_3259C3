# CLASSIC HDD identity-only read-only USB diagnostic capture.
# Does not flash the bridge, write LBAs, change disk metadata, or issue ATA SET commands.
# Invokes only sg_scan, sg_vpd (SCSI INQUIRY EVPD), and Windows Get-Disk/Get-PhysicalDisk.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidateNotNullOrEmpty()]
    [string[]]$Devices,

    [ValidateSet('before','after')]
    [string]$Stage = 'before',

    [string]$OutputRoot = (Join-Path (Get-Location).Path 'orico-identity-diagnostics')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
foreach ($device in $Devices) {
    if ($device -cnotmatch '^PD[0-9]+$') {
        throw "Only explicit sg3_utils Windows PD<n> device names are accepted: $device"
    }
}
if ($Devices.Count -ne (@($Devices | Select-Object -Unique).Count)) {
    throw 'Device names must be distinct'
}
$scan = (Get-Command 'sg_scan.exe' -ErrorAction Stop).Source
$vpd = (Get-Command 'sg_vpd.exe' -ErrorAction Stop).Source
$target = Join-Path $OutputRoot $Stage
if (Test-Path -LiteralPath $target) {
    throw "Refusing to overwrite previous $Stage capture: $target"
}
New-Item -ItemType Directory -Path $target -Force | Out-Null

function Capture-External {
    param([string]$Executable, [string[]]$Arguments, [string]$Filename)
    $savedErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $stdout = & $Executable @Arguments 2>&1 | Out-String -Width 300
        $resultCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $savedErrorActionPreference
    }
    $stdout | Set-Content -LiteralPath (Join-Path $target $Filename) -Encoding UTF8
    if ($resultCode -ne 0) {
        Write-Warning "$Filename returned code $resultCode. Check whether VPD page 0xB1 is supported."
    }
    return @{ file=$Filename; exit_code=$resultCode }
}

$invocations = @()
$invocations += Capture-External -Executable $scan -Arguments @('-b','-s') -Filename 'sg_scan.txt'

$phys = Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,BusType,MediaType,Size,UniqueId
$disks = Get-Disk | Select-Object Number,FriendlyName,BusType,Size,OperationalStatus
$phys | Format-Table -AutoSize | Out-String -Width 300 |
    Set-Content -LiteralPath (Join-Path $target 'get_physical_disk.txt') -Encoding UTF8
$disks | Format-Table -AutoSize | Out-String -Width 300 |
    Set-Content -LiteralPath (Join-Path $target 'get_disk.txt') -Encoding UTF8

foreach ($device in $Devices) {
    $invocations += Capture-External -Executable $vpd -Arguments @('--page=0',$device) -Filename "$device-supported-vpd.txt"
    $invocations += Capture-External -Executable $vpd -Arguments @('--page=bdc',$device) -Filename "$device-b1-decode.txt"
    $invocations += Capture-External -Executable $vpd -Arguments @('--page=bdc','--hex',$device) -Filename "$device-b1-hex.txt"
}
$summary = [ordered]@{
    purpose = 'ORICO CLASSIC identity-only VPD B1 and Windows read-only snapshot'
    capture_time = (Get-Date).ToString('o')
    stage = $Stage
    devices = $Devices
    transport = 'SCSI INQUIRY EVPD only; no firmware or block writes'
    invocations = $invocations
    metadata_caution = 'Local output may include device serial/unique IDs; do not commit unsanitized output'
}
$summary | ConvertTo-Json -Depth 6 |
    Set-Content -LiteralPath (Join-Path $target 'summary.json') -Encoding UTF8
Write-Host "Read-only capture saved at: $target"
Write-Host "Compare before/after B1 (0001=nonrotating, 0000=not reported, 0401..FFFE=rpm) and Windows MediaType."
Write-Host "A zero/unknown B1 does not prove Windows MediaType=HDD."
