# CLASSIC 032 — DEFINITIVE CORRECTION: both owner 64KiB FWUpdater backups are ORIGINAL SPI's DIFFERENT banks

Date 2026-12-04. This **supersedes the incorrect causal/provenance interpretation in CLASSIC 031**. Owner specifically asked to identify all apparent "changes" and explain how `fw(1).bin` and `after_test_flash.bin` could differ despite no firmware flashing between earlier captures. **Root cause is now cryptographically proven.** These files are **NOT sequential versions of the same original W1 firmware.** They are selected **different W1 banks already simultaneously present in a single full owner SPI captured on Dec 1**.

## Sources: independently re-fetched actual GitHub ZIP and actual owner uploads

Original exact GitHub archive `resources/intake-20261202:resources/owner_backups/binaries_only.zip`, blob `1a4efce913ea346d96d29435efbfe340fd262339`, 232659B, SHA256 `81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311`. Obtained through connected GitHub as base64, reconstructed in isolated ATL, zip+original CRC/hash verified; **both identical 524288B** `orico_spi_1.bin` and `orico_spi_2.bin` raw SHA256 **`6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`**. Recorded capture 2026-12-01 16:25:15, BEFORE attempted 2026-12-04 flash.

Owner's actual conversation attachments examined in container, bytes hashed:
- `fw(1).bin`, 65536B, SHA256 `682aa3342dc512a4bd32d8bb0b4c67e5eadf23fe6b89f7ae515ba05f46ca6793`.
- `after_test_flash.bin`, 65536B, SHA256 `225c72a1bef171d63de05213be557dd30dd3c6f8d6392076f0710fc220db0049`.

## Bank mapping: exact all 65536 bytes, not sampled or visual

For *each* user 64KiB file, put back only three four-byte metadata fields `+0x200`, `+0x208`, `+0x3FC` (which are **zero in both FWUpdater exports**), then calculate SHA256 and compare with actual exact 65536 bytes in the archived SPI.

| User filename | Actual matching original SPI slice | Raw original slice SHA256 | SHA256 after restoring original three words |
|---|---|---|---|
| `after_test_flash.bin` | **bank 0**, `0x00000..0x0FFFF` | `b0177d532cda3096397990bffd27fd225f9c45087c7d5aee7c45438fe9d15d18` | EXACT MATCH |
| `fw(1).bin` | **bank 1**, `0x20000..0x2FFFF` | `5fd4db25cf05917f3f313c0fcd1881cb831c2560cfb18cbdfa13cfab934a1d4e` | EXACT MATCH |

| Relative 64KiB offset | Bank 0 original | Bank 1 original | Both user's 64KiB exports |
|---|---|---|---|
| `0x0200..0x0203` | `5AC369E1` | `5AC369E1` | `00000000` |
| `0x0208..0x020B` | `28E8D2E7` | `D4CF9AB1` | `00000000` |
| `0x03FC..0x03FF` | `82FCA975` | `F355A00E` | `00000000` |

The reverse test is equally exact: make a copy of the archived bank0 first64KiB, zero only those12 bytes -> SHA of attached `after_test_flash.bin`; repeat on archived bank1 first64KiB -> SHA of attached `fw(1).bin`. Their complete 65536B contents match byte-for-byte, not merely a header or prefix. **The zeroed 12 bytes are systematic export differences, observed in both files; the specific updater instruction that blanks them is not yet traced**, so do not insist this was device firmware alteration. Prior CLASSIC030 incorrectly compared `fw(1)` to **bank 0** instead of **bank 1**; CLASSIC031 falsely suggested new historical distinct firmware. Both must be corrected and annotated, not erased.

## All 44,348 alleged "changed bytes" explained by bank comparison

These are **normal cross-bank differences** within the same original SPI captured Dec1, not time-dependent edits or outcome of failed Dec4 programming:

| Relative 64KiB span | Meaning | Different bytes |
|---|---|---:|
| `0x0000..0x03FF` | Common chip/project header, both exports have same zeroed words | **0** |
| `0x0400..0x07FB` | Different per-bank configuration payload | **86** |
| `0x07FC..0x07FF` | Matching each bank's config CRC | **4** |
| `0x0800..0x0FFF` | Same reserved gap | **0** |
| `0x1000..0x37FF` | Separate full W1 code present in each bank | **10,070** |
| `0x3800..0xBDFF` | W1 USB bank0 continuation; bank1 copier W1 ended and is padded with zeros | **34,184** |
| `0xBE00..0xFFFB` | Both bank tails padded with zeros | **0** |
| `0xFFFC..0xFFFF` | Distinct outer CRC of W1 | **4** |
| **TOTAL** | **44,348 original cross-bank diffs** | **44,348** |

Independently checked each 64KiB file's config/W1 CRC and exact CODE structure:
- **bank0** after-file: config `ExternalUSB3.0`, `JBOD`, `Reserved`; config word `C0AE0000`; W1 coded body `0xAE00` = **44544B =43.5KiB**, decoded W1 inner checksum `D5669434` PASS; outer W1 CRC `833328F9` PASS; config CRC `1D0DDDD9` PASS.
- **bank1** fw1-file: config `JMicron Disk`, `COPIER RAID0 RAID1 LARGE CLONE`; config word `C0280000`; W1 coded body `0x2800`=**10240B=10KiB**, decoded W1 inner checksum `570044AB` PASS; outer W1 CRC `B104403E` PASS; config CRC `3F822E8A` PASS.
- Both unused remaining W1 ranges to `0xFFFB` are exactly zero after their correct body ends.
- The full GitHub raw SPI includes **both W1 banks at these two different lengths** and two identical W2 CODE bodies `SPI[0x10000:0x1FFFC] == SPI[0x30000:0x3FFFC]` in the same original. Original end-of-bank footer words `28E8D2E7` vs `D4CF9AB1` intentionally differ.

A strict self-contained [read-only reproducer](verify_owner_bank_exports_20261204.py) was committed and run in isolated ATL against the exact authenticated original GitHub archive plus normalized 65536B blocks reconstructed from those very same archived bank slices; their SHA256 exactly matched the actual owner attachments (both hashes verified independently locally). Result: **PASS**, two exact 64KiB assignments, both W1 checksums/CRC PASS, 44348 independent cross-bank byte count, original W2 body duplicates equal. Owner-local second offline check analyzed actual attachments directly, produced a sanitized 3.2KiB JSON proof SHA256 `5df69265a6ac37601fd8b2fae59a799cb9aea8b893391c6420542f0e2455e920` and complete 44348-byte cross-bank text-diff gzip SHA256 `a231a17ddeec789a965db26f3048bbfcca0d947cd74a14839c8a7b44e7fb3caa`, retained in conversation artifact store, **not committed to GitHub** because raw firmware-derived bytes can expose project/owner-specific code.

## Strong conclusion and honest residual uncertainty

**Conclusive:** The 44348 differences in the two user-provided 64KiB files are **normal different banks of the same original firmware that already existed on Dec1**. The owners' claim "nothing had been flashed between the historical file and Dec1 manual USB backup" is entirely consistent with the bytes; earlier assistant alarm of huge firmware replacement **was incorrect**. Both files are genuine owner-original BANK-SPECIFIC references, with fw1 bank1 and after bank0. No need to rebase pinned full 512KiB firmware builder, and NEVER splice FWUpdate bank1 W1 into bank0 and call it a patched image.

**Not proven by these files:** how FW Update Utility chose which bank to read at each run; it may depend on `CloneProduct`/GUI options, but no direct updater backup dispatch trace has established that causal selector. Nor can these files establish whether **W2 was written or preserved by the failed update**, since neither 64KiB export includes W2 address ranges `0x10000...` and `0x30000...`. Owner's postfail USB/UASP + SCSI healthy and live B1 value unchanged at `0001` are separately supported observations, not proof no SPI bytes changed. Only a **fresh full 524288B read-only SPI dump** can prove absolute postfailure equality, and does not require another flash attempt. Owner specifically does not want repeated SPI backup questioning; respect.

**Corrective action:** mark CLASSIC031 historical-original interpretation **SUPERSEDED BY CLASSIC032**, notify LEAD/W08/DIAG/INT, preserve original SHA6d2282... and existing W01/GHIDRA/EMU analysis, no firmware release/hardware flash/stage promotion. Audit original source immutable. No device requests sent, no binary firmware edited; isolated ATL worker used for source verification only.
