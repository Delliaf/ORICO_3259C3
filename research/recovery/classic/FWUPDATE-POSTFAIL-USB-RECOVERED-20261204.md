# CLASSIC 028 — owner confirms ORICO survived cold reboot after FW Update Utility "Programming Fail!!"

**Date:** 2026-12-04; scope: post-incident live evidence and a strictly offline readback classifier. No actual USB, disk sector, flash, vendor updater or hardware commands executed by CLASSIC in this session.

## Owner's NEW live post-failure observations

Owner explicitly reports **EXPERIMENTAL F01/F02 firmware was NOT successfully flashed**, performed a complete power-off and restart, and system still shows **SSD** (original defect). Owner independently supplied these current Windows results:

```text
Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -match 'VID_152D' }
Status OK  Class SCSIAdapter   FriendlyName [Windows USB UAS storage device]

sg_scan -b -s
PD0 [C] <NVMe> host SSD
PD1 [E] <Usb> External USB3.0 0007
SCSI2:0,0,0 claimed=1 pdt=0h External USB3.0 0007
```

The first attempt to run `sg_scan` from `C:\Program Files\smartmontools\bin` returned no output, but after changing to the user's `binaries_only` folder, the owner ran the working instance, producing the clear exact result above. Do not equate no output from the first cwd with absent device; **second command has valid enumeration**.

**Verified conclusion:** USB VID152D has a present PnP UASP adapter after the cold restart, and one 4TB ORICO single-bay HDD enumerates as disk `PD1` under SCSI. The host still classifies it SSD, matching original observed defect. The bridge's USB descriptor `bcdDevice=0007` / SCSI string `0007` is not a full SPI or running CODE hash. **No evidence device is currently bricked**, but **no proof nothing was written** (it may boot original surviving bank, another ROM fallback, or a partial image). `Programming Fail!!` remains generic DLL API result; no vendor log/sense stage. Do not infer this failure occurred before erase. The owner believes failure happened before writing; this is plausible, not yet proved.

**Immediate physical decision:** STOP repeat flashing/erasing, no device reset or random INI toggling to reproduce; no filesystem repair or large disk I/O. Owner already performed full power cycle; do not admonish them for this already completed action, nor ask to repeat it or ask about SPI backup again. Single PD1 is correct because second enclosure bay is physically empty. Treat mounted 4TB real HDD as valuable until declared safely isolated by owner.

## Strongest low-risk next evidence

1. Optional one-shot **standard read-only SCSI B1** command on stable PD1, using the same proven earlier command `sg_raw --readonly --request=36 PD1 12 01 B1 00 24 00`. If bytes4–5 remain `0001`, strongly consistent with stock behavior, and Windows SSD matches, but **not** a byte-exact current flash proof. If B1 says `0000` or `1518`, that suggests changed runtime behavior, but the firmware image must still be verified separately.
2. Actual 512KiB **read-only** SPI content using **previously validated corrected DIAG0.2.1 vendor FA FULL 32 chunks** (not the older 0.2.0 FA address bug which repeated first32KiB 16 times). This is optional and requires stable, isolated setup and no activity; reading is a real USB diagnostic and may perturb firmware, so do not equate it with purely passive Windows PnP. If the owner already has an after-failure 524288B image, no new USB command is needed. The historical 0.2.1 dual read yielded exact owner baseline SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`. An observed post-failure exact same SHA would prove *current returned flash contents* match baseline, not that no transient erase/write happened or running CODE was already attested.
3. New `classify_postfail_spi_readback.py` is an **OFFLINE, READ-ONLY** binary comparison tool requiring the original `binaries_only.zip`, known exact EXP01 BIN, and separately obtained 524288B postfailure SPI readback. It verifies both pinned SHA256s, then classifies exact original vs exact EXP01 vs changed/partial/other using SHA and byte-level offsets, prints only aggregate counts/hashes/no user identifiers. Rejects a wrong-length 64KiB updater dump; do not mistake it for complete full SPI. Does not read the user's USB controller or flash.
4. Qualified local tests in CLASSIC isolated server against exact pinned original+EXP01: exact original PASS (0 diffs), exact EXP01 PASS (36 diffs), one synthetic mixed-half partial PASS (18 code/CRC diffs), synthetic unrelated one-byte change PASS, too short/long readbacks REJECTED. All read-only host code, no physical operations or device I/O.

Use as a future offline comparator (only **after** acquiring full read-only SPI; paths are illustrative):

```powershell
python classify_postfail_spi_readback.py --owner-original-zip .\binaries_only.zip --EXP01-bin .\ORICO_3259C3_105.1.0.7_IDENTITY_F01_F02_EXPERIMENTAL.bin --actual-spi-readback .\after_fail_raw_524288.bin
```

**What this does NOT support:** no user postfail raw B1 result yet; no postfail SPI image readback yet; no claim exact original SPI unchanged, no proof installer never began writing or working NAND contents restored, no determination of GUI specific failure code or capacity-mismatch cause. The real user's main goal positive Windows MediaType=HDD still **not implemented** by EXP01 (may only change B1 to unknown 0000 under cache=0; actual WD40EFAX 5400RPM expected `1518`).

## Handoff / stages

CLASSIC027 incident now updated: status **USB/UASP and SCSI healthy after cold restart**, not "USB status unknown" anymore. Flash physical content remains unknown until full independent readback. Preserve prior formal ADR0004 gates (EQ0 paper READY; stock EQ1/EQ2 NOT ADMITTED; EQ3 modified BLOCKED, W08 modified export hold, four formal AUDIT F03/F05 blockers OPEN); no authorization to repeat flash. Owner previously requested not to be questioned about SPI backup. Coordinate DIAG read-only validated FA output availability and W01/W08 host flash writer program-stage instrumentation **offline**, not by repeating GUI firmware update on production hardware. No vendor firmware file changes, no host GUI script, no real device USB or flash operations this turn.
