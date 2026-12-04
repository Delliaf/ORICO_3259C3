# CLASSIC — stock USB identity capture, one physically populated bay

**2026-12-04**. This report is a sanitized interpretation of owner-provided `before.zip` from Windows, not a second USB execution by CLASSIC. Preserve original archive locally; **do not upload serial/UniqueId or full raw identifiers to GitHub**.

## Physical clarification

The owner explicitly confirms **one disk is installed, the second bay is empty**. Therefore the only currently enumerated ORICO disk in the captured `sg_scan -b -s` is **PD1**; PD2 "No such device" exit69 is the expected result of probing a non-enumerated device, **not** evidence of USB fault or failed disk detection. The other PD0 is host NVMe and must NOT be used for ORICO tests. Do not expect a LUN for an empty bay or assume PD1 remains stable after a reconnect.

## Captured original/stock results from the owner's actual supplied ZIP

- `sg_scan.txt`: Windows physical `PD1` / SCSI2:0,0,0 / "External USB3.0", volume E:, one USB physical device. `PD0` is an unrelated NVMe drive. No `PD2` entry.
- `get_disk.txt`: one externally connected USB disk, **4,000,787,030,016 B** Online; separate NVMe excluded.
- `get_physical_disk.txt`: Windows for ORICO `External USB3.0`, BusType **USB**, MediaType **SSD**. This establishes owner's immediate reported defect at baseline.
- `PD1-supported-vpd.txt`: standard `sg_vpd --page=0 PD1` returned success (exit0), listed Block device characteristics `bdc` (0xB1) in supported VPD page list (also sv/sn/di/bl/lbpv, private C1/C3).
- `PD1-b1-decode.txt` and `PD1-b1-hex.txt`: both `sg_vpd --page=bdc` exited **97**, with exact tool diagnostic `invalid VPD response; probably a STANDARD INQUIRY response` and `Malformed SCSI command response`. **No trustworthy B1 word** is available in these two reports; don't infer 0001 or 0000 directly from this failed command. Could be bridge firmware B1 handler, USB SCSI pass-through, or tool path; can't infer root cause from the error string alone.
- `PD2-*.txt`: all requests exited **69 / No such device**. Given owner's empty second bay, these are **expected test selection errors** and should be excluded from a USB firmware defect claim.

## Correction to CLASSIC first diagnostic

The v1 `diag_hdd_identity_readonly.ps1` allowed caller-supplied nonexistent `PDn` and reported irrelevant warnings. New [v2 script](diag_hdd_identity_readonly_v2.ps1) reads `sg_scan` first and only issues read-only SCSI inquiries to currently enumerated `<Usb>` `PDn` entries. The exact v2 scan regex was independently tested against owner ZIP: **USB list = [PD1]**, not PD0 or PD2. It also improves process stdout/stderr logging (avoid Windows PowerShell NativeCommandError multiline record) and optionally performs the **fixed, read-only** raw CDB `12 01 B1 00 24 00` via `sg_raw --readonly --request=36 PD1 ...`, without opening an arbitrary command interface to the user. Source-only, not yet tested on user's Windows host or real ORICO hardware.

Next safe read-only isolated test on the current original firmware, provided no concurrent heavy writes:

```powershell
# Minimal raw retrieval of B1 before firmware change:
sg_raw --readonly --request=36 PD1 12 01 B1 00 24 00
# Optional v2 logged collection with no other PDns, stored in new v2 output directory:
.\diag_hdd_identity_readonly_v2.ps1 -Devices PD1 -Stage before -ProbeRawB1
```

These are alternatives, not instructions to run both repeatedly. If sg_raw returns a malformed standard INQUIRY response, an unsupported indication, disconnect, or other error, retain exactly the output and do not keep polling. A correct VPD B1 page should start `00 B1` (subject to peripheral qualifier byte) with a 2-byte page length, then nominal RPM in bytes4–5; never guess bytes when command failed. There has been no observed result from `sg_raw` yet. Distinguish SCSI bridge page advertises 0xB1 from valid response processing; the former alone does not validate media-type descriptor.

**Experimental image state unchanged:** existing exact F01/F02 SHA256 `e46835f9dbc0776f5f86a9dc5b039014429ac87c1c6c9bdc891a36f799a43bf9` in-memory build. Earlier internal synthetic/diagnostic data indicates false B1 nonrotating 0001 may become unknown 0000, which is not guaranteed Windows HDD. Direct stock B1 read has failed; a correctly decoded raw response and later read-only Windows comparison would offer a stronger independent acceptance oracle. No modified firmware export, no physical operations by CLASSIC, stage gates unchanged.

No second physical disk is present and the owner requests no further SPI backup questions. Respect that preference; retain existing review stage state without recurring demands to owner.
