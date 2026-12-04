# ORICO CLASSIC: SCSI INQUIRY VPD B1 before/after, read-only capture.
# Only Windows sg3_utils PD<n> USB devices. No flash, sector or ATA SET commands.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string[]]$Devices,

    [ValidateSet('before', 'after')]
    [string]$Stage = 'before',

    [string]$OutputRoot = (Join-Path (Get-Location).Path 'orico-identity-diagnostics-v2'),

    [switch]$ProbeRawB1
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (@($Devices | Select-Object -Unique).Count -ne $Devices.Count) {
    throw 'Duplicate PD device names'
}
foreach ($dev in $Devices) {
    if ($dev -cnotmatch '^PD[0-9]+$') {
        throw "Specify Windows sg3_utils device IDs only (PD0, PD1, ...): $dev"
    }
}
$scanExe = (Get-Command 'sg_scan.exe' -ErrorAction Stop).Source
$vpdExe = (Get-Command 'sg_vpd.exe' -ErrorAction Stop).Source
$rawExe = $null
if ($ProbeRawB1) { $rawExe = (Get-Command 'sg_raw.exe' -ErrorAction Stop).Source }

# Use ProcessStartInfo to capture native command diagnostics without verbose
# PowerShell NativeCommandError records (common with Windows PowerShell 5.1).
function Invoke-ReadOnlyTool {
    param(
        [string]$Exe,
        [string[]]$Argv,
        [string]$OutputPath,
        [string]$Kind
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    # Arguments are constructed only from script constants and validated PDn tokens.
    $psi.Arguments = ($Argv -join ' ')
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $process = [System.Diagnostics.Process]::Start($psi)
    try {
        $out = $process.StandardOutput.ReadToEnd()
        $err = $process.StandardError.ReadToEnd()
        $process.WaitForExit()
        $code = $process.ExitCode
    }
    finally { $process.Dispose() }
    $transcript = "COMMAND: $([System.IO.Path]::GetFileName($Exe)) $($Argv -join ' ')`r`nEXIT_CODE: $code`r`nSTDOUT:`r`n$out`r`nSTDERR:`r`n$err`r`n"
    [System.IO.File]::WriteAllText($OutputPath, $transcript, [System.Text.Encoding]::UTF8)
    $state = if ($code -eq 0) { 'ok' }
             elseif ($out -match 'invalid VPD response' -or $err -match 'invalid VPD response') { 'malformed-vpd-or-passthrough' }
             elseif ($out -match 'No such device' -or $err -match 'No such device') { 'device-missing' }
             else { 'error-or-unsupported' }
    if ($code -ne 0) { Write-Warning "$(Split-Path $OutputPath -Leaf): $state (exit code $code)" }
    return [pscustomobject]@{ test = $Kind; exit_code = $code; status = $state; file = (Split-Path $OutputPath -Leaf) }
}

$root = Join-Path $OutputRoot $Stage
if (Test-Path -LiteralPath $root) { throw "Refusing to overwrite previous capture: $root" }
New-Item -ItemType Directory -Path $root -Force | Out-Null
$scanResult = Invoke-ReadOnlyTool -Exe $scanExe -Argv @('-b','-s') -OutputPath (Join-Path $root 'sg_scan.txt') -Kind 'scan'
if ($scanResult.exit_code -ne 0) { throw 'sg_scan failed; no further device commands executed' }
$scanText = [System.IO.File]::ReadAllText((Join-Path $root 'sg_scan.txt'))
$usbPd = @([regex]::Matches($scanText, '(?im)^\s*(PD[0-9]+)\s+\[[^\]]+\]\s+<Usb\s*>') |
           ForEach-Object { $_.Groups[1].Value })
if ($usbPd.Count -eq 0) { throw 'No USB PDn entries found in sg_scan; refusing further SCSI requests' }
$valid = @()
$missing = @()
foreach ($dev in $Devices) {
    if ($usbPd -contains $dev) { $valid += $dev }
    else { $missing += $dev; Write-Warning "Skipping $dev: not a currently enumerated USB PDn. Present USB devices: $($usbPd -join ', ')" }
}

Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,BusType,MediaType,Size,UniqueId |
    Format-Table -AutoSize | Out-String -Width 300 |
    Set-Content -LiteralPath (Join-Path $root 'get_physical_disk.txt') -Encoding UTF8
Get-Disk | Select-Object Number,FriendlyName,BusType,Size,OperationalStatus |
    Format-Table -AutoSize | Out-String -Width 300 |
    Set-Content -LiteralPath (Join-Path $root 'get_disk.txt') -Encoding UTF8

$results = @($scanResult)
foreach ($dev in $valid) {
    $tests = @(
        @{ Argv = @('--page=0', $dev);    Name = "$dev-supported-vpd.txt"; Kind = 'supported-vpd' },
        @{ Argv = @('--page=bdc', $dev);  Name = "$dev-b1-decode.txt";   Kind = 'b1-decoded' },
        @{ Argv = @('--page=bdc','--hex',$dev); Name = "$dev-b1-hex.txt"; Kind = 'b1-hex' }
    )
    foreach ($test in $tests) {
        $results += Invoke-ReadOnlyTool -Exe $vpdExe -Argv $test.Argv -OutputPath (Join-Path $root $test.Name) -Kind $test.Kind
    }
    if ($ProbeRawB1) {
        # Exactly six-byte SCSI INQUIRY EVPD page 0xB1, allocation 36 bytes.
        # Byte 0=12 (INQUIRY), byte1=01 (EVPD), byte2=B1 (page),
        # bytes3..4=00 24 (36-byte max data-in), byte5=00.
        # This is NOT a generic arbitrary sg_raw command interface.
        $results += Invoke-ReadOnlyTool -Exe $rawExe -Argv @('--readonly','--request=36', $dev, '12','01','b1','00','24','00') -OutputPath (Join-Path $root "$dev-b1-raw36.txt") -Kind 'b1-raw36'
    }
}
$summary = [ordered]@{
    purpose = 'ORICO CLASSIC identity-only VPD B1 USB read-only capture v2'
    captured_at = (Get-Date).ToString('o')
    stage = $Stage
    requested_devices = $Devices
    enumerated_usb_devices = $usbPd
    checked_devices = $valid
    not_enumerated_devices = $missing
    raw_b1_enabled = [bool]$ProbeRawB1
    commands = $results
    cautions = @(
        'A supported page in VPD0 is not proof that requesting that page yields valid bytes',
        'B1 0000 means rotation rate unknown; it does not ensure Windows MediaType=HDD',
        'Local raw reports may include device serial or unique ID; sanitize before publishing',
        'No hardware programmer restore or firmware modification was performed'
    )
}
$summary | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $root 'summary.json') -Encoding UTF8
Write-Host "Read-only USB capture saved to: $root"
Write-Host "Enumerated USB PDn: $($usbPd -join ', ')"
Write-Host "Checked: $($valid -join ', '); absent/not USB: $($missing -join ', ')"
if (-not $ProbeRawB1) {
    Write-Host 'If B1 remains malformed and a second read-only check is desired, rerun with -ProbeRawB1 and a fresh OutputRoot.'
}
