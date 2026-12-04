# CLASSIC 027 — user actual firmware attempt: generic "Programming Fail!!", no log provided

**Date:** 2026-12-04. **Incident urgency:** possible altered/partially erased SPI; current device state UNKNOWN. Owner reports an actual attempted update of experimental ORICO 3259C3/F01+F02 firmware through FW Update Utility v1.19.17.6 and exact GUI `Programming Fail!!`; owner says **no log was produced/provided**. Do not invent phase of failure, percent progress, USB sense code, status of HDD or current SPI readback. The owner did not say whether flash programming had begun, whether bridge still enumerates, whether Windows sees the HDD, or whether the reported GUI was still active after failure.

## Immediate no-write stop

1. **No repeated `Run` or second flashing attempt, no erase-only, no reset, no firmware header/CRC forcing, no alternate tool hopping.**
2. If the GUI or bridge shows active programming/progress, leave USB/power alone until that activity stops. If final fail has appeared and there is no progress, preserve current state; do not force a power cycle simply to "see if fixed".
3. Avoid writes, filesystem repair, active transfer and long stress tests to the user's valuable attached 4TB WD HDD. If power/USB is still stable and the mounted filesystem is accessible, treat it as data to protect; avoid abrupt detach. Future physical removal only after software confirms idle and safe power-down; do not ask repeated SPI-backup questions (owner preference).
4. **Read-only current Windows USB presence first**:
```powershell
Get-PnpDevice -PresentOnly |
  Where-Object { $_.InstanceId -match '^USB\\VID_152D' } |
  Select-Object Status,Class,FriendlyName,@{
    Name='VIDPID'
    Expression={ [regex]::Match($_.InstanceId,'VID_[0-9A-Fa-f]{4}&PID_[0-9A-Fa-f]{4}').Value }
  }
```
This reports USB VID/PID presence **without sharing serial/instance suffix**. Can additionally run `./sg_scan -b -s` **only if** current PnP shows device present/stable and no flash operation still active; `sg_scan` issues ordinary SCSI discovery inquiries. Do not issue speculative vendor writes, MCU reset or hot-plug to acquire a log.
5. The diagnostic separation: USB PnP absent → boot/recovery triage; PnP present but no SCSI LUN → USB storage interface failure / recovery path; PnP+SCSI present → possible recovery still, not proof SPI content unchanged. If stable and operation admitted separately, a **read-only** full SPI firmware readback and byte-for-byte compare with original/EXP01 can establish actual write extent, but this was **not done** and is **not part of immediate first triage**.

## Exact vendor program's original 1.19.17.6 failure branch

The owner-provided **exact** EXE SHA256 `1b35ac4362b83debc7892702ca3183264811248a04d774d21c0680de7e51bfd6` and matching DLL SHA256 `667b4c24788f397b354bfc6b51dd78a65b39033f3003392962cbdf9e4f3f40d3` are already verified from the 2026-12-02 owner `resources/intake-20261202` archived `FwUpdateTool_v1_19_17_6.zip`.

- The literal GUI string `Programming Fail!!` occurs once in EXE at raw offset `0x95468`, memory `VA 0x00496A68`.
- At GUI `VA 0x00403D09` `CMP DWORD PTR [EBP-0x80],0`, `JE 0x403D85`. The branch at `0x403D8B` loads `0x496A68` for the status label.
- Preceding GUI logic at `VA 0x00403C50`, `0x00403C9B`, `0x00403CDF` conditionally calls **different** imported DLL functions and stores their returned result in that same local variable, retries some failures, then updates status according to the final result. Thus **the same "Programming Fail!!" can mean different low-level causes**, not an error code with unique source.
- The underlying DLL contains diagnostic strings for `Get Information from Flash`, `FlashSectorErase`, `[FWUpdate] Write`, `Update End-User Firmware failed`, etc.; the owner's instance has no detailed stage/sense-code log supplied and these strings alone do NOT prove any one was hit. Failure may occur before erase, during programming or after some modification.
- New static read-only [verifier](qualify_fwupdate_programming_fail_generic.py) hashes exact EXE and DLL, verifies generic failure string+branch opcodes and 3 predecessor callable sites; [result](FWUPDATE-PROGRAMMING-FAIL-027-RESULT.json), SHA256 `56f3d3baf9b31e9287837f3239710e048e827ca8ca9fc5e8edbab397f4d6e8ac` reports **both "any flash bytes changed" and "no flash bytes changed" as unconfirmed**.

The earlier **CLONE product firmware** classification error was independently proved in CLASSIC025 to come from **ordinary** updater's two unequal footer CRC words; that check does not explain the newer generic `Programming Fail!!`. Changing INI `CloneProduct=1` is correct only for that classification guard, not a certificate of correct full 512KiB SPI update flow. The UI screenshot examined in CLASSIC026 showed `Include NVRAM` and `Setting ProductSN(In-Code)` checked and 4TB HDD mounted; actual user's exact checkbox state at this later attempt is UNKNOWN, and no claim that recommended values were applied or that hardware flashing was stopped is warranted.

**Original vs experimental full SPI** remains verifiable offline and hashes unchanged: stock SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`, EXP01 `e46835f9dbc0776f5f86a9dc5b039014429ac87c1c6c9bdc891a36f799a43bf9`. Owner's desired HDD indication remains unproven for F01/F02 (may emit B1 unknown `0000`, whereas owner's 5400RPM HDD needs nominal B1 `1518`). Do not encourage another flash attempt to test this issue.

**Governance:** EQ1/2 NOT ADMITTED, EQ3 BLOCKED, W08 output/modified-export hold and formal F03/F05 AUDIT blockers OPEN. This user event does not auto-promote any stage; capture exact observed post-failure USB/bridge status, then coordinate recovery and subsequent diagnostics with LEAD, AUDIT, W08 and DIAG. No further USB commands, physical reset, hardware operations, flash, or local Windows probes were executed by CLASSIC. Hardware failure/USB state must not be inferred from owner message alone.
