# CLASSIC — First experimental HDD/SSD identity-only trial preflight

**Date** 2026-12-04. **Request:** owner wants to try a first ORICO 3259C3 firmware with the narrow user-visible result "Windows shall no longer identify attached HDDs as SSDs". **Priority now: identity first, no Always-On/No Auto Standby, no combined NAS Edition.** Owner hardware intent acknowledged, NOT interpreted as operation-specific authorization under main ADR-0004, and not a release waiver. No device action, experimental output or new modified firmware file exported by this checkpoint.

## What we have right now — reproducible narrow candidate, not an actual HDD classification guarantee

- Original owner archive ZIP SHA256 `81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311`; exact stock image 524288 B SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`. Two corrected USB diagnostic stock firmware full reads in DIAG 0.2.1 match, but are **not** programmer recovery.
- Existing CLASSIC/W08 manifest [identity.json](identity.json), Git blob `a6105f488db1bb6a9420861b8dc3cf94d03c6769`, ID `classic-identity-experimental`. It changes **F01** original W2 `20AD 60 08` to `80 08` (skip TRIM-heuristic false SSD inference) and **F02** original W2 `20B7 E5 40` to `E5 43` (physical port index vs logical index). This leaves power management, cache, STOP/FLUSH, W1, standby, device recovery code and other original CODE unmodified by the manifest.
- **Fresh 2026-12-04 independent deterministic in-memory rebuild** under `orico-run --light classic`: authorized owner original ZIP + pinned W08 builder `patches/builder.py` blob `59f5ece201417b64e4ed181304eb1e9fff249def`, `builder_v2.py` blob `abb340ea567dbd5ed0c45f7fca2dd67ed900d729`, `window1_codec.py` blob `b5acec43035105cb99af4f02c80df14c85ee09f3`. Exact candidate SHA256 **`e46835f9dbc0776f5f86a9dc5b039014429ac87c1c6c9bdc891a36f799a43bf9`**, 524288 B; two in-memory builds byte-identical; 36 total byte differences: only raw W2 CODE offsets `120AD`, `120B8`, `320AD`, `320B8` plus32 integrity metadata bytes. All10 outer CRCs and2 W1 inner checksums in builder, configuration preserved, diff outside allowed spans unchanged, `release_approved=false`, `hardware_validated=false`. This directly reconfirms prior EXP01 result, not a fresh 82k-case native regression. No binary file written in this experiment.
- Historical W05 local actual W2 CPU matrix (82,944 cases) and W02 original identity work were qualified as **bounded virtual inputs only**. More importantly, exact DIAG-selected 4C00..07 RPM cache bytes were all **zero**; with F01/F02, B1 response **becomes 0000 = not reported/unknown** rather than prior **0001 = nonrotating / SSD** for applicable bad stock path. It does NOT populate B1 with a positive nonzero physical rotation rate and is NOT proof Windows `MediaType=HDD`. Original ATA IDENTIFY word217 might include plausible rotation value, but no verified producer links its accepted per-bay value to W2 RPM cache at4C00..03; freshness, logical-physical mapping and empty/SSD support remain unqualified. Never hardcode 5400RPM or assume TRIM proves SSD. A second stronger HDD identity candidate requires correct live per-port ATA ID and standards-accurate B1 encoding.
- Different user-visible observations must not be conflated: (a) VPD B1=0001 wrong SSD, (b) VPD B1=0000 rotation not reported, and (c) Windows `Get-PhysicalDisk.MediaType=HDD`. Changing (a) to (b) does **not necessarily** produce (c). Another layer/driver heuristic may be involved. The first experiment can validate which actually changes; outcome criterion is read-only B1 and read-only Windows media-type inspection, not guessing it beforehand.

## Narrow acceptance for owner-requested *first* physical experiment

Not a procedure or permission to flash yet. The first candidate shall contain **F01+F02 only** from verified original; **do not** combine F07 No Auto Standby, F03/F05, R1/R2, E2 or experimental recovery/voltage changes. A full Native NAS Edition linker or full EMU is **not** a prerequisite to first *scope-qualified* candidate trial under ADR-0004; existing formal blockers and scope-specific G0/G1/G2/G3 remain for any modified image. A separate distinction must be made between allowing a bounded *identity-only* test and approving the universal always-on/data-safe production firmware.

Entry/exit conditions for first physical candidate:
1. **Stock-only EQ1** planned and individually admitted after actual board/SPI flash identity, voltage, programmer compatibility, electrical isolation, containment, immutable backup paths and abort/recovery criteria. Requires independent AUDIT review and explicit OWNER permission for **that** operation. Read entire flash via external programmer and compare twice with original baseline/hash; full matching backup is EQ1 **exit evidence**, not a prerequisite to submitting the *first* safe read plan. Do not equate original USB bridge reads with physical recovery.
2. **Stock-only EQ2** separately admitted/reviewed/consented. Restore **stock** from independent backup and verify complete readback to show physical recovery; success is EQ2/G3 exit. Hardware must be powered/isolated within qualified limits and the valuable two HDDs must be fully disconnected from the enclosure; not a vague "I own a CH340" assurance.
3. **EQ3** after G0/G1, *scope-appropriate* G2/G3 and release-hold handling by W08/LEAD, independent AUDIT recommendation and distinct OWNER permission. First candidate with no production drives; assess enumeration, actual VPD B1 and downstream disk mapping using only disposable media or no disks. Do not automatically restore valuable 4TB drives to a controller with unqualified candidate storage/flush/reset behavior.
4. Distinct test outcome classes: `B1=0000` only = removes false SSD descriptor but **does not prove HDD detection**; Windows `MediaType=HDD` + tested per-port proper VPD B1 for both actual physical HDD identities would satisfy user's immediate visible objective in that constrained test; any empty-port, capacity, LUN reversal, USB reset or ATA error must not be mislabeled as success. Any uncertain behavior, changed disk signature, missing disk, data integrity issue = stop and restore stock. Full EQ4 observation then EQ5 disposition, not immediate production release.

**Current status:** EQ0 paper READY; stock EQ1/2 NOT ADMITTED; modified EQ3 BLOCKED, EQ4 NOT ADMITTED, EQ5 NOT RUN. AUDIT's four F03/F05 original formal blockers remain OPEN; W08 modified export hold OPEN. Even F01/F02 alone is **not** a demonstrably correct HDD identification solution: current verified candidate's B1 unknown is the narrowest short-term experiment. For a solution guaranteed to report HDD, trace live accepted IDENTIFY word217 to per-bay VPD B1 with actual native ABI and independent review, then create a new separately identified candidate. Do not silently call current one ready.

## For later read-only Windows result intake

With **a separately admitted test and already safely connected disposable drive**, collect before/after `Get-PhysicalDisk | Select FriendlyName,BusType,MediaType,Size,UniqueId` and `Get-Disk | Select Number,FriendlyName,BusType,Size,OperationalStatus` in Windows PowerShell, plus the same exact SCSI VPD B1 bytes for each distinct LUN using an approved read-only observation. This records Windows's actual classification instead of inference from source code. Do not run `Set-PhysicalDisk -MediaType HDD` as a workaround for ordinary USB disks: Microsoft documents that it applies to physical disks added to a Storage Spaces pool, not regular primordial-pool disks. No disk initialization, formatting, write load or in-service experiment with production data.

## LEAD / W02 / W01 / AUDIT / W08 integration

- CLASSIC owns this **strict single-purpose** user-requested first-trial preflight and historical EXP01 source finding.
- W01/W02/GHIDRA/EMU can independently bound the original staged IDENTIFY word217 and RPM cache per-physical-port ownership; do not rely on 4C00 cache zero to infer "HDD".
- DIAG owns factual board identity/electrical recovery evidence for separate EQ1/2 submission; LEAD decides stage packet; AUDIT independent gates; W08 exact output/export controls.
- No switch of owned workstream, unauthorized image output, owner hardware operation or unreviewed patch to physical flash in this checkpoint.

**Reproduce deterministic in-memory image locally:**

```python
from pathlib import Path
import sys,hashlib,json
source=Path("<authorized original archive and pinned W08 builder directory>")
sys.path.insert(0,str(source/"patches"))
import builder,builder_v2
stock=builder.load(source/"binaries_only.zip")
manifest=json.loads(Path("research/recovery/classic/identity.json").read_text())
trial,report=builder_v2.build(stock,manifest)
assert hashlib.sha256(trial).hexdigest()=="e46835f9dbc0776f5f86a9dc5b039014429ac87c1c6c9bdc891a36f799a43bf9"
assert len(trial)==524288 and report["changed_bytes"]==36
assert report["configuration_preserved"] and report["outside_allowed_ranges_unchanged"]
assert not report["release_approved"]
# dry-run only: no export, no USB programming
```
