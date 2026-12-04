# CLASSIC 024 — OWNER REQUEST: EXP01 F01/F02 TEST BINARY EXPORTED PRIVATELY

Date 2026-12-04. Direct owner request: "давай прошивкуу". Scope strictly previous F01+F02 identity-only experiment. DO NOT confuse a delivered research file with admission to modified-image EQ3 flashing.

## Private experimental image supplied

Using owner-source ZIP `binaries_only.zip`, original 524288-byte SPI SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`, and pin-verified W08 `builder_v2.build()`, CLASSIC generated **physical 524288-byte binary image**:

`ORICO_3259C3_105.1.0.7_IDENTITY_F01_F02_EXPERIMENTAL.bin`

SHA256 **`e46835f9dbc0776f5f86a9dc5b039014429ac87c1c6c9bdc891a36f799a43bf9`**. This equals prior EXP01 image hash; repeated builder execution byte-identical; original/modified verification against both code copies and 10 outer +2 inner checksum invariants; original E0 0565 configuration preserved. Exactly 4 CODE-byte diffs at raw SPI offsets `120AD` (`60->80`), `120B8` (`40->43`), `320AD` and `320B8`, plus 32 dependent checksum/mirror metadata bytes (36 changed in total). Original W1 payload, all non-edited CODE, original trailing configuration unchanged. No F07 standby, No Auto Standby, R1/R2, E2 or full NAS Edition content.

Private owner-directed ZIP bundle `ORICO_IDENTITY_F01_F02_EXPERIMENTAL_20261204.zip` (121331 B), SHA256 `994f0df16f10a6aac2d47aa71fd601cac948952dd3ab976a79eaed7666d9cbfd`, contains image, `README_FIRST.txt`, `SHA256SUMS.txt`, `manifest.json`, `build_report.json`. ZIP archive integrity re-read PASS; contained BIN complete hash re-read PASS. Transferred through a private, time-limited, one-download Termalin link to owner; not included in GitHub and not exposed as an unrestricted public release.

Separately prepared a standalone source-only reproducible patch/rebuilder package in current user chat `ORICO_IDENTITY_F01_F02_LOCAL_REBUILD.zip` with `ORICO_identity_F01_F02_rebuild.py`; it checks exact original SHA and safely reconstructs the exact hash without hardware access or file overwrite. This tiny artifact can be used after the Termalin one-time link expires.

## Explicit non-claims and physical gate

* **THIS IS NOT A CONFIRMED HDD-MEDIATYPE FIX.** Owner's original stock raw SCSI B1 returns `0001` SSD even though real HDD is 5400RPM and supports TRIM. Bounded prior F01/F02 tests on zero RPM-cache can return B1 `0000` unknown, which does not guarantee Windows MediaType=HDD. It does NOT supply owner HDD-specific positive `1518` or guarantee Windows behavior.
* **THIS IS NOT AN AUTHORIZED FLASh.** Owner asked for a binary; no physical operation or demonstration of modified software on hardware in this turn. Under ADR-0004 status remains EQ0 paper READY; stock EQ1/EQ2 NOT ADMITTED; EQ3 BLOCKED, EQ4/5 not run. Four formal F03/F05 AUDIT blocks and W08 modified export hold OPEN. Explicit owner's request to receive research image does not by itself document stage-specific admission; modified image release remains under independent review.
* Never flash with valuable HDD installed. No claim data integrity, physical recovery or correctness of targeted host update tool. The 512KiB file is an exact full SPI image, not guaranteed valid as input to any particular vendor USB flasher. Do NOT infer that checksum correct means safe boot after USB flashing.
* No hardcoded 5400RPM patch was introduced. Future true fix needs confirmed per-port fresh ATA Word217 → B1 cache consumer path and scope-specific qualification.

No unique device identifiers or original owner binary bytes are committed to GitHub. Under direct user request, private test bundle exists in CLASSIC owner-private scratch at `/srv/orico-lab/scratch/classic/tmp/ORICO_IDENTITY_F01_F02_EXPERIMENTAL_20261204.zip`. CLASSIC consumed existing W08 sources but did not change builder, run hardware flash, or modify other worktrees. W08 and LEAD should be informed of this out-of-repo private experimental export and note current modified-export hold remains.
