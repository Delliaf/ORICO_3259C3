# CLASSIC 031 — owner redefines the historical original as FW Update Utility 64KiB fw(1).bin; reconcile with GitHub 512KiB SPI

Date 2026-12-04. The owner supplied a new **actual original export** `fw(1).bin` and explicitly says this is the earliest, **canonical original from the same FW Update Utility**; the file `after_test_flash.bin` was produced after the failed EXP01 programming attempt. Owner is unsure of the earlier GitHub dump's origin, recalling correctly that it was obtained using manual USB vendor commands. The source/original distinction now has material implications for every downstream firmware-baseline claim.

## Three independent, NON-INTERCHANGEABLE sources

| Reference | File format/size | SHA256 | Provenance |
|---|---:|---|---|
| **Owner-designated historical FW Update Utility canonical original** | `fw(1).bin`, **65,536 bytes** | **`682aa3342dc512a4bd32d8bb0b4c67e5eadf23fe6b89f7ae515ba05f46ca6793`** | User current conversation upload; owner states earliest original via same utility; exact capture time and target physical session not independently recorded |
| **After failed FW Update Utility programming** | `after_test_flash.bin`, **65,536 bytes** | **`225c72a1bef171d63de05213be557dd30dd3c6f8d6392076f0710fc220db0049`** | User current conversation upload, after 2026-12-04 `Programming Fail!!` |
| **Existing GitHub W08/CLASSIC original SOURCE SPI** | `resources/intake-20261202:resources/owner_backups/binaries_only.zip`, two identical **524,288-byte** SPI dumps | **`6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`** for full raw SPI; ZIP SHA256 `81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311`; Git blob `1a4efce913ea346d96d29435efbfe340fd262339` | Owner prior manual USB corrected FA full-read / filename `ORICO_Backup_20261201_162515/orico_spi_1.bin`, capture recorded as **2026-12-01 16:25:15**. This archive is a different evidence source and 512KiB baseline for pinned builder. |

**Repository inventory:** `resources/intake-20261202/resources/INDEX.md` lists owner archive `binaries_only.zip` but not `fw(1).bin`. Checked exact file names in the archived branch, its manifest and its archive's ZIP members (`orico_spi_1.bin`, `orico_spi_2.bin`, `orico_header.bin` only). No independent `fw(1).bin` file or SHA `682aa334...` in the checked owner intake inventory. This does not claim exhaustive Git history/other app caches. The new user-supplied raw firmware is **not committed to GitHub**, only hashes and comparison evidence; existing public owner-reference intake forbids publishing new private data without separate review.

## Exact side-by-side byte comparisons

The **two provided 65,536-byte dumps have the same 1,024-byte JMS565 header**, zero bytes in the same three early four-byte fields (`0x0200..0x0203`, `0x0208..0x020B`, `0x03FC..0x03FF`), and exactly **44,348 byte differences** (67.67%). Region breakout:

| Range | Changed bytes | Interpretation |
|---|---:|---|
| `00000..003FF` | 0 | project header + early normalized metadata equal |
| `00400..007FF` | 90 | configuration and SCSI device strings/profile differ |
| `00800..00FFF` | 0 | reserved/gap same |
| `01000..0FFFB` | 44,254 | substantial distinct W1 CODE/data, not an EXP01 W2 patch |
| `0FFFC..0FFFF` | 4 | different valid W1 outer CRC |
| **total** | **44,348** | two coherent different W1/configuration images |

**Visual string anchors:** new historical `fw(1).bin` config includes ASCII `JMicron Disk`, `COPIER`, `RAID0`, `RAID1`, `LARGE`, `CLONE`; postfail `after_test_flash.bin` includes `ExternalUSB3.0`, `RAID0`, `RAID1`, `JBOD`, `Reserved`. User's actual Windows USB reported `External USB3.0` even BEFORE failed 2026-12-04 attempt (CLASSIC022 and earlier), so new `fw(1)` is not proven the immediately pre-EXP01 active configuration.

**Both 64KiB dumps independently have correct native CRCs under the independently verified W08 bit/word ordering algorithm**, despite the 44K differences:

| Region CRC | `fw(1).bin` computed = stored | `after_test_flash.bin` computed = stored |
|---|---|---|
| CONFIG `[0x400,0x7FC)` expected at `0x7FC` | `3F822E8A` **VALID** | `1D0DDDD9` **VALID** |
| W1 `[0x1000,0xFFFC)` expected at `0xFFFC` | `B104403E` **VALID** | `833328F9` **VALID** |

Valid CRC supports that these are two distinct internally coherent W1 exports, not accidental random corruption; it is **NOT** a complete proof of 512KiB SPI boot integrity or evidence of when the change occurred.

Against the archived **GitHub 512KiB raw SPI first64KiB** (SHA `b0177d532cda3096397990bffd27fd225f9c45087c7d5aee7c45438fe9d15d18`):

- `after_test_flash.bin` differs by **only 12 zeroed bytes** in `0x0200..0203` (`5AC369E1`→0), `0x0208..020B` (`28E8D2E7`→0), `0x03FC..03FF` (`82FCA975`→0); **65,524 bytes equal**. Restore those twelve known archived original values into user after-file and whole SHA exactly matches the GitHub original 64KiB prefix; this is a full-byte cryptographic comparison.
- `fw(1).bin` differs from the same archived prefix at **44,360 bytes** (the 44,348 actual differences from after plus 12 metadata zeros; none overlap).
- Even after zeroing the above three fields on GitHub full SPI first64KiB **or** old EXP01 first64KiB, its SHA becomes exactly the uploaded after-file SHA `225c72a1...`. Previous CLASSIC030 reported this correctly but that report did NOT yet have the newly supplied owner earliest `fw(1).bin`.

**Critical chronology:** the GitHub 512KiB manual USB archive is recorded as **2026-12-01** and its W1/config already match 2026-12-04 `after_test_flash.bin` (except 12 normalized header fields). The user screenshot and `sg_scan` before the recent failure also had `ExternalUSB3.0`. Thus **the 44,348-byte W1/config difference cannot be causally assigned to the 2026-12-04 failed EXP01 program** solely because after-test differs from the newly nominated `fw(1).bin`; a different profile/change predates it, or `fw(1).bin` was captured from another session/context. Exact original `fw(1)` capture date remains unknown. **This is a provenance discrepancy to be reconciled, not proof the failed updater rewrote W1**.

## Canonical naming decision for ongoing work

Respect owner's designation: **`fw(1).bin` is canonical owner-claimed *historical FW Update Utility 64KiB original reference*.** Keep **the archived complete raw SPI as a SEPARATE, confirmed full-length, byte-exact 2026-12-01 source/reference input** required by W01/GHIDRA/EMU and all pinned W08 original-based reconstruction and EXP01. Neither should overwrite the other, and no new full 512KiB "fw1" image should be fabricated by grafting its W1/config onto archived W2 banks. That would be an unsupported hybrid with different calculated bank/metadata and unknown host/routing safety. Until proven complete full SPI from identical physical session, do not rebase or rewrite builder hash `6d2282...`, existing original-relative findings, or EXP01 SHA on a truncated historical 64KiB file. Mark the full 512KiB archived image provenance as "owner USB-captured as of Dec1", **not "the earliest factory state"**.

## Safety and evidence limits

- No actual hardware read, flash, vendor updater or USB request was done for this comparison. Both newly uploaded files read only from user conversation files.
- User-reported after-test `Programming Fail!!`, post-power-cycle VID152D/UASP/SCSI functional, and B1 read-only still `0001`. No postfail full 512KiB raw SPI readback exists in this chat; no evidence F01/F02 W2 banks altered or intact.
- Valid W1/config CRC does not make either 64KiB export usable as complete SPI backup or exact all-bank recovery image. Do not write either as 512KiB or mix sections; do not perform an unnecessary "rollback" on working enclosure.
- LEAD, W08 and DIAG should preserve both source classes and investigate capture chronology or firmware mode lineage offline; no new speculative firmware release/flash approval.


---

## CLASSIC 032 dated correction — 2026-12-04 (definitive; overrides earlier interpretation)

**This CLASSIC 031 report's conclusion that `fw(1).bin` is a distinct older firmware revision is INCORRECT.** The owner is correct that no actual firmware programming needed to happen between captures.

The actual GitHub archived 512KiB `binaries_only.zip` SPI original was re-fetched, unpacked and byte-exact compared against both user 65536B exports with the correct bank offsets. `fw(1).bin` matches **bank 1 original SPI `[0x20000,0x30000)`**, and `after_test_flash.bin` matches **bank 0 original SPI `[0x00000,0x10000)`**. Both match every byte except the same three four-byte export-normalized header positions `0x0200,0x0208,0x03FC` which are zero in the updater exports. Restoring those bank-specific original 12 bytes gives cryptographically EXACT original block hashes `5fd4db25...` for fw(1) bank1 and `b0177d53...` for after bank0. Bank1 W1 has original decoded length `0x2800` and valid inner checksum `570044AB`; bank0 W1 length `0xAE00` and valid checksum `D5669434`; all payload/config CRCs PASS. Both were already present *simultaneously* in the Dec1 original archived SPI.

Therefore **the 44,348 user-file byte differences are cross-bank W1/config variations within the SAME original**, NOT 44,348 changed firmware bytes between dates or evidence that failed Dec4 firmware upload rewrote W1. The earlier origin/provenance speculation above is superseded but retained as historical audit trail. **Read the newer authoritative [CLASSIC032 exact source proof](OWNER-TWO-BANK-EXACT-FORENSICS-20261204.md), [repro verifier](verify_owner_bank_exports_20261204.py), [formal 032 result](RESULT-CLASSIC-LEGACY5-032.json).** The actual post-failure W2 content and updater bank selection logic remain unproven, as neither 64KiB export includes W2 code.
