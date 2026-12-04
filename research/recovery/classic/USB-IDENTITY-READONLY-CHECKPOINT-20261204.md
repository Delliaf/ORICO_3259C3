# CLASSIC — owner-confirmed first identity-only trial: USB read-only diagnosis and actual flash gate

**2026-12-04**. This follows `IDENTITY-ONLY-FIRST-TRIAL-PREFLIGHT-20261204.md` and direct owner wording: **"Подтверждаю. Я могу прошивать? У нас есть способ диагностики этого исправления usb командами?"**

**Decision:** accept owner's intent to trial the identity-only experiment and make the offline diagnostics available now. This **is not** proof of an already safely connected external programmer, physical original full-image backup, demonstrated restore, correct flash voltage/isolated rails, or a separately scoped and independently approved flash operation. Under main ADR-0004 existing LEAD/AUDIT EQ1 and EQ2 stock-only conditions remain, then EQ3 separate candidate admission. No physical commands or image export in this checkpoint.

## What read-only USB actually measures

A standard **SCSI INQUIRY EVPD** for page `0xB1` ("Block Device Characteristics", often abbreviated `bdc`) returns the *bridge's* advertised nominal rotation rate in big-endian bytes4–5. It is not necessarily the actual ATA IDENTIFY state, and it does not prove that Microsoft Windows changes `MSFT_PhysicalDisk.MediaType`.

- `00 01` = nonrotating / SSD.
- `00 00` = rotation rate **not reported**. This is the known EXP01 F01/F02 limitation in selected DIAG fixture where `4C00..07` were all zero.
- `15 18` = 5400RPM and `1C 20` = 7200RPM, **examples only**; do not assume user's actual disk RPM or force them into firmware.
- Actual Windows output is a **separate observational endpoint**: `Get-PhysicalDisk | Select DeviceId,FriendlyName,BusType,MediaType,Size`. Prior observed SSD label was on two 4TB USB HDDs.

**Existing original USB diagnostic bench 0.2.1** successfully performed **two corrected 524288-byte read-only vendor `FA` stock image reads**, exact owner baseline SHA256, and safely selected non-atomic XDATA excerpts. This verifies the actual *stock readback path* and selected cached bytes, not a fully general JMicron debug API, a replacement firmware boot attestation, physical SPI restore, an ATA word217 live guarantee, or read-only ownership under arbitrary MMIO addresses. Do not use the stock FA diagnostic as a generic raw SFR/IRQ debugger. The observed original DIAG B1=0001 and RPM cache zero are historical, non-atomic and not across the same physical time as new Windows/media-type observations. Direct B1 is preferred for first trial.

Windows `sg3_utils` syntax is documented to support `PD<n>` / `PhysicalDrive<n>` device names and `sg_scan -b -s` mapping. Do **not** infer PDn from stale volume letters or assume the enclosing two-LUN controller appears as one PD. Confirm both exact disk numbers at each capture.

## Ready now: owner-run before/after script

`research/recovery/classic/diag_hdd_identity_readonly.ps1` is read-only with respect to the device and invokes only `sg_scan.exe`, `sg_vpd.exe`, `Get-Disk`, `Get-PhysicalDisk`; it captures local files under distinct before/after paths and refuses to overwrite an earlier stage. It requires explicitly named `PD<n>` devices. It **does not write or export firmware**, issue ATA SECURITY/SET FEATURES, write disk LBAs, modify cache or reset the bridge.

From an elevated PowerShell on Windows with `sg3_utils` available, **after verifying `sg_scan` maps the right ORICO LUN(s)**:

```powershell
sg_scan -b -s
.\diag_hdd_identity_readonly.ps1 -Devices PD1,PD2 -Stage before
# Only after separately admitted firmware test and re-enumeration (not now):
.\diag_hdd_identity_readonly.ps1 -Devices PD1,PD2 -Stage after
```

Substitute actual `PDn` values shown at that moment. Output folders `orico-identity-diagnostics/before` and `.../after` contain page0 and pageB1 human/hex, both Windows disk tables, selected PDn, operation exit status. **The provided owner host has not been used to run this script**, so its exact Windows USB pass-through response is not yet demonstrated; `sg_vpd` may return UNSUPPORTED/ILLEGAL REQUEST and that is evidence of transport capability, *not* failure of firmware or proof of a page value. Every disk-level action in this script is a standard read-only SCSI INQUIRY; it may still trigger firmware side effects as any management request, and the ORICO has a known disconnect history. Avoid concurrent transfer/large writes while observing. Do not commit unsanitized output containing device serial/UniqueId.

Manual equivalent (safe while still on stock):

```powershell
sg_scan -b -s
sg_vpd --page=bdc PD1
sg_vpd --page=bdc --hex PD1
sg_vpd --page=bdc PD2
sg_vpd --page=bdc --hex PD2
Get-PhysicalDisk | Select DeviceId,FriendlyName,BusType,MediaType,Size
```

Optional `smartctl -i` for *selected* `PDn` may disclose actual ATA disk RPM/identity only when bridge SAT pass-through supports it; lack of support does not invalidate B1 evidence. Never assume a raw `FA` XDATA read at `4C00` is atomically equivalent to ATA IDENTIFY or B1.

## First physical write conditions (NOT fulfilled yet)

- **EQ1** must be individually defined/reviewed/consented for the exact board/flash/programmer access and electrical voltage/rail/isolation limits. Its exit is externally captured **full original SPI backup matching baseline**. Two corrected USB vendor FA firmware reads are not external unbrick guarantees.
- **EQ2** separately allowed original-image restoration, independently read back and checked in full; *demonstrated rollback* is G3 evidence, still NOT RUN.
- **EQ3** requires separate candidate-specific release/export/qualification disposition. Existing `identity.json` F01/F02 hash `e46835f9dbc0776f5f86a9dc5b039014429ac87c1c6c9bdc891a36f799a43bf9` is a deterministic dry-run experimental candidate only; it is **NOT guaranteed to change Windows MediaType from SSD to HDD**. If B1 becomes 0000, report exactly "no longer claims SSD / now unknown" but not "HDD fixed".
- Both production HDDs disconnected from the bridge for physical recovery/write work. An actual postflash test with removable expendable medium is a separate authorized operation. Preserve original drive content and incident recovery possibility.
- Full NAS Edition linker/completion is not an EQ1/EQ2 prerequisite. G0/G1 and scope-appropriate G2/G3, W08 modified export hold, independent AUDIT review and LEAD/OWNER stage disposition still apply; four formal AUDIT F03/F05 blockers OPEN.

No flash binary, physical USB commands, full SPI backup, electrical measurement, flash operation or owner-host read-only session was performed in this work item. **Next actionable evidence:** run the **read-only stock** script locally and compare pageB1/Windows; on the hardware side, complete an actual operation-specific stock-only EQ1 packet with correct chip-voltage and programmer mapping before any EEPROM write.
