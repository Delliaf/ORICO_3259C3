# CLASSIC 026 — owner FW Update Utility GUI 1.19.17.6 compatibility and least-extra-write settings

**Date 2026-12-04**. Owner supplies a screenshot of FW Update Utility 1.19.17.6, states they intend to flash the privately assembled F01+F02 experimental full-SPI image and asks to check compatibility and choose checkboxes. No hardware commands were issued by CLASSIC, no GUI operations performed by CLASSIC, no physical flash performed. Do **not** copy screenshot's Windows username/full source path, unique IDs, or data drive letters into firmware binaries or repository logs.

## What this exact screenshot actually establishes

- GUI title: **FW Update Utility v1.19.17.6**
- Device lookup: **Chip JMS565 Series**, USB transport **UASP / ExternalUSB3.0**. This is consistent with the raw original target project header **`0565/JMS565`**, not a new identity pin or proof of the physical marked silicon.
- Existing device firmware version displayed: **105.01.00.07**, matching the known original baseline.
- A 4TB owner's real HDD remains mounted (screenshot shows nonempty drive mapping); **do not click Run with the valuable HDD still physically connected**. Second bay is empty.
- `Flash Type` string is visually **truncated** in the screenshot. Exact JEDEC flash identity, physical capacity, voltage/rail and number of actual flash chips **cannot be inferred from this screen**.
- `RD Version`: checked; `Read/Write Buffer`: checked but *disabled/grey*; `Include NVRAM`: checked; `Setting ProductSN(In-Code)`: checked; `Control Two Flashes`: unchecked; `Erase All Flash Only`: unchecked; `Backup Old Firmware Only`: unchecked; `Backup File`: empty; `Run` available. Status field blank. These are GUI states, not proof an update already took place.

## Independent exact vendor binary inspection of GUI settings

Previously pinned owner archive `FwUpdateTool_v1_19_17_6.zip` SHA256 `000d8bc3d8299a3a9569e6b1f25a16d632494646680819492ece6e09d3227c4b`; EXE `1b35ac4362b83debc7892702ca3183264811248a04d774d21c0680de7e51bfd6`; DLL `667b4c24788f397b354bfc6b51dd78a65b39033f3003392962cbdf9e4f3f40d3`. Both static only, no PE execution. `qualify_fwupdate_gui_flags.py` checks hash, exact opcode signatures and named exports in EXE for FIVE distinct setters:

| GUI setting | Exact DLL setter | VA | Stored host variable |
|---|---|---|---|
| Include NVRAM | `JM_SetJMNVRamchk` | `10004330` | `1004360C` |
| Setting ProductSN(In-Code) | `JM_SetPrdSNchk` | `10004400` | `1009A910` |
| Control Two Flashes | `JM_SetWriteTwoFlashChk` | `100043F0` | `1009A5FF` |
| Erase All Flash Only | `JM_SetEraseOnlyCheck` | `10004410` | `1009A911` |
| CloneProduct (INI) | `JM_SetCloneProduct` | `10004740` | `1009A912` |

Each exact setter is `MOV AL,[ESP+4]; MOV [global],AL; MOV EAX,1; RET`. The real CLONE worker reads host **Include NVRAM variable at VA1001400B** and **WriteTwoFlash variable at VA100141FF**; these controls are real, not UI labels only. The actual *effect* of disabling `Include NVRAM` on all SPI sectors/metadata has **not** been proven by a device readback: it should be considered least intrusive preference, **not preservation guarantee**.

Also verified clone worker at `VA10013F54..10013F93` obtains source file size and compares rounded `ceil(size/1024)` against a **target-dependent capacity value**; for our exact **524288B (512KiB)** image the required bound is **512** in that code path. This screen does **not** prove the target-reported capacity meets that bound. The file's correct CRC, 0565 header and "JMS565 Series" GUI label are **necessary evidence**, not sufficient to guarantee that the host programs original 0x80000 SPI layout, preserves custom settings, boots successfully, or fixes Windows HDD. The special code also has a branch for 0x20000 file sizes, so a tool accepting a file does not establish that arbitrary file sizes/partitioning are safe.

Earlier CLASSIC 025 exact normal vs CLONE identification: the normal updater rejects the DIFFERENT 32-bit bank CRC values 0x1FFFC and0x3FFFC in BOTH the owner's stock original and EXP01. CLONE uploader rejects EQUAL values. No corruption or counterfeit; do not equalize CRCS. Stock normal header 0565, EXP01 unchanged. `FwUpdateTool.ini` `[Clone Product Setting]/CloneProduct=1` is correct **host mode selection for this classifier only**, not a candidate admission or proof of board-specific USB programming safety.

## Least-extra-write GUI settings, conditional only

For a firmware-code-only identity experiment, the least-expansive host GUI state (NOT authorization to initiate flashing) is:

- `RD Version`: leave checked (additional diagnostic/backup controls visible; not a write-mode qualification).
- `Include NVRAM`: **uncheck** (avoid intentionally asking to rewrite user customization; not a full preservation guarantee).
- `Setting ProductSN(In-Code)`: **uncheck** (avoid intentional new product serial and device-identity mutation).
- `Control Two Flashes`: **leave unchecked**. This means two physical serial flash chips, **not the two HDD bays**. The number of chips on the user's actual PCB is not proved by the GUI, despite the two synchronized Window2 banks in one 512KiB dump.
- `Erase All Flash Only`: **leave unchecked** (erases flash rather than installing firmware).
- `Backup Old Firmware Only`: **leave unchecked for firmware-programming context**; separate backup-only operations have their own scope; as related documented experience shows, an FW Update Utility backup can be only 64KiB and NOT a full 512KiB SPI dump.
- `Read/Write Buffer`: shown grey/disabled, do not toggle.
- `FwUpdateTool.ini`: `CloneProduct=1` only; no fabricated checksum/header and no changes to project identity `0565`.

**CRITICAL: do not click Run in this state until verification of 512KiB full SPI format vs host update range, NVRAM persistence, and operation-specific independent physical admission.** User asks about actual flashing and is ready to act; warnings must be direct and non-vague, but do not claim that selecting "least intrusive" is a proven safe operation. Disconnect the valuable real 4TB HDD physically with enclosure completely powered down before any real flash. This cannot be substituted by removing its Windows drive letter or unmounting E:.

## Target functionality acceptance and next W08/W01 contract

**EXP01 is still not an HDD fix qualified on hardware**: the real original's SCSI B1 nominal-rotation is **0x0001** while owner actual SAT reports **5400 RPM + TRIM Available**. Existing minimal F01/F02 may yield **0x0000** unknown, not positive correct HDD **0x1518**, and Windows might remain SSD/Unspecified. Even if CLONE mode lets the user flash, the user-demanded Windows `MediaType=HDD` is not a guaranteed outcome. Firmware export SHA256 `e46835f9dbc0776f5f86a9dc5b039014429ac87c1c6c9bdc891a36f799a43bf9`; project `1065` is not inserted or changed.

Remaining before safe positive green light: independently verify target actual flash chip reported capacity and exact host CLONE byte ranges, including full 512KiB SPI original vs vendor-updater format; NVRAM and serial protection readback; mixed flash/chip variants; independent hardware qualification and per-operation owner scope. **Formal EQ1/2 NOT ADMITTED, EQ3 BLOCKED, W08 modified export hold and four independent F03/F05 AUDIT blockers OPEN.** User explicitly said do not ask about SPI backup again; honor this, without assuming independent restore is technically demonstrated by a chat claim. No new firmware image, flash commands, device operations, hardware data or personal paths were published in this checkpoint.

**Static verifier:** `qualify_fwupdate_gui_flags.py`; exact source verifier result `FWUPDATE-GUI-FLAGS-RESULT.json` (5/5 opcode setters + clone worker reads + 512KiB length bound), report SHA256 `959558367e5cc9f8b43f6c2d5a147b3b1df782a6d45c5b63a278da7f62e259e1`. No claims of actual user Windows GUI execution by CLASSIC.
