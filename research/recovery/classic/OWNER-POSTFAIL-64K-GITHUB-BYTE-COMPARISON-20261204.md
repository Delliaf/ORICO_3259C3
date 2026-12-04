# CLASSIC 030 — actual owner postflash backup is truncated/normalized 64KiB, not a full SPI image

Date: 2026-12-04. Owner asked "Вот тогда тебе текущий бэкап. Сравни с исходным на гитхаб вручную" and attached `after_test_flash.bin`. This is a **real, user-provided post failed-update file**, unlike previous pure diagnostic report. The original owner backup is the GitHub archived source in branch `resources/intake-20261202`, blob `1a4efce913ea346d96d29435efbfe340fd262339`, path `resources/owner_backups/binaries_only.zip`; verified `git show ... | sha256sum` of archive matches pinned source ZIP SHA256 `81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311`. Its `orico_spi_1.bin` and `orico_spi_2.bin` are 524,288 bytes each, original baseline SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`. The user-provided 64KiB file was NOT added to GitHub and no private code/serial contents are published here.

## Exact file metadata

| File/region | Bytes | SHA256 |
|---|---:|---|
| Postfailed-flash `after_test_flash.bin` | **65,536** | **`225c72a1bef171d63de05213be557dd30dd3c6f8d6392076f0710fc220db0049`** |
| Original entire raw SPI | **524,288** | `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f` |
| Original first64KiB `[0:0x10000)` | 65,536 | `b0177d532cda3096397990bffd27fd225f9c45087c7d5aee7c45438fe9d15d18` |
| EXP01 F01/F02 first64KiB | 65,536 | `db405e65bcfd4e15c3bd821ff23387018b41e51b1cb6d071bfd39ea1e3583a4d` |

The user's file starts with the expected JMS565 project header. Independent **16 × 4096-byte SHA comparisons** show chunks `0x1000..0xFFFF` exactly equal to GitHub original source (15/16 block hashes). Only first4KiB differs. The owner-uploaded first4096 bytes were losslessly compressed to a 215-byte zlib blob and compared against the actual original first4096 bytes in isolated W05 lab. **Exactly 12 bytes differ**, all of them original nonzero to all-zero:

| Offset (raw SPI) | Original | User after-failure 64KiB | EXP01 |
|---|---|---|---|
| `0x0200..0x0203` | `5A C3 69 E1` | `00 00 00 00` | `5A C3 69 E1` |
| `0x0208..0x020B` | `28 E8 D2 E7` | `00 00 00 00` | `D8 08 33 C3` |
| `0x03FC..0x03FF` | `82 FC A9 75` | `00 00 00 00` | `C4 B3 70 C3` |

Known verified W08 `builder.py` semantics: `0x0208..0x020B` is the mirror of W2 footer field `0x1FFFC..0x1FFFF`; `0x03FC..0x03FF` is the first-bank outer header CRC. `0x0200..0x0203` is another nonzero metadata field with exact meaning NOT established in this checkpoint; don't label all three CRCs. The separate first-bank W2 footer and the second-bank copy are **not included** in the 64KiB file.

**Decisive independent proof:** take the first65,536 bytes from *either* GitHub original raw full image or known, pinned EXP01 F01/F02 experimental full image `e46835f9dbc0776f5f86a9dc5b039014429ac87c1c6c9bdc891a36f799a43bf9`; replace ONLY the three spans above with zero bytes; calculate the resulting first64KiB SHA256. In both cases the result is **exactly** `225c72a1bef171d63de05213be557dd30dd3c6f8d6392076f0710fc220db0049` — the owner's postfailed-file SHA256. This establishes whole-file equality to both normalized source profiles and exactly the 12 zeroed fields, with no gaps or extrapolated byte contents.

## Technical interpretation

The sample is exactly **one eighth** of true full SPI and contains zeroed header/CRC-related metadata. It could be an updater-managed export that masks selected header words; this is a plausible explanation, **not demonstrated without proving how FW Update Utility v1.19.17.6 wrote the file**. Alternatively actual flash bytes read from those addresses could be zeroed; this file alone does not distinguish file normalization from physical state.

**It is impossible to decide whether EXP01 W2 was flashed or partially flashed from this sample.** EXP01 edits are in W2 raw offsets `0x120AD`, `0x120B8`, `0x320AD`, `0x320B8`, all outside the supplied 64KiB. After these three metadata fields are zeroed, original and EXP01 first64KiB yield the **same** file. The owner performed real postfailure SCSI B1 raw test, which remains `0x0001` SSD and reboots successfully; that demonstrates no observed F01/F02 effect in current selected USB response, **not byte-exact full SPI integrity**.

This **64KiB file must never be treated as a full raw SPI backup or used to flash a 512KiB device**, padded to 512KiB, or used to repair CRC without the original content. Prior tested corrected DIAG0.2.1 vendor FA captured two valid full 524288B backups; older 0.2.0 reused first32KiB and failed. Safe future evidence if wanted is a *separately obtained and verified full-length read-only* dump, compared against GitHub source and experimental image; not another firmware flash.

## Governance and actions

Current physical condition unchanged: owner rebooted ORICO successfully, UASP/USB + SCSI PD1 enumerated, Windows still SSD. No new firmware programming or USB commands executed by CLASSIC; only offline uploaded-file and actual pinned GitHub source comparisons. Stage gates, W08 output hold, four formal AUDIT blockers unchanged. No repeated requests to owner about SPI backup. Notify W08 and DIAG that the 64KiB updater backup loses metadata and cannot prove dual-bank integrity. No embedded user serial, WWN, or original proprietary code copied here.
