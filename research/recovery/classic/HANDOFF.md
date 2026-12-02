# W05 Classic EXP01 — identity candidate and power-path boundary

Research only, not approved for flashing. Issue #5 / PR #11; scope coordination requested in #17 comment 7352233172 (no reply observed at start). W02/W03/W04 retain finding ownership; W08 retains builder and release ownership. W05 branch only, parent 787f7075db9b2cf72ec6f4cabb891ec4d00784ed, tested source checkpoint 59cc339930ffe9d2fb218d4fadb76444ab203aa3. No new F IDs. No modifications to other workstreams.

## Pinned inputs and environment

Governance main AGENTS blob 8bf6af52db5fbd6db86fe2fd512f356d37aad1de, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66, WORKSTREAMS ab2e756ad8f23440892f12a266def687b9cb636e, validation 13d4a1d39c65cdeb33d8f3cf91212a7468299356. W02 f96adee94ecadf98b7c0583657082099d9b72eba; W08 7805e305a3bab3e14348d3484688572f5a25137f; emulator core pin 917e974a935a9f75fccd585964f6d9bc52c4983c (E4B core unchanged). W01 96fcc834d7d645e220a5b9430d0e36af6baf10a9 Phase22A.4 plus earlier Phase3/10/11/21/22B.1; PR21 06efe6264f28510f7d743b2ef241348d0d3694db handoff read; no Ghidra implementation imported. W04 7054865681ff33fa59e364786c3957a1742c7557 evidence only. Resource pin 02e86fadfa8a4565642de6768beb4f3325f31f56. Original already owner-uploaded backup transferred into separate private ATL directory, no other worktree touched; no sandbox restart. ZIP SHA256 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311, two reads verified and raw SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Python 3.13.5, GCC with C11 strict warning flags. Initial sandbox intake failed (python alias absent and argument length); fixed using bounded base64 chunks, python3 and per-blob SHA checks. Eight initial source blobs and three native core blobs matched pinned remote data before testing.

## Build and evidence

Manifest identity.json is W08 v2 schema. It contains two dependent changes, each applied in both W2 copies:
- F01 CPU 20AD, 60 08 -> 80 08 (unconditional skip of the TRIM-based SSD selection).
- F02 CPU 20B7, E5 40 -> E5 43 (use port index rather than logical index).

Local original raw SHA verified. Actual SPI output SHA256 e46835f9dbc0776f5f86a9dc5b039014429ac87c1c6c9bdc891a36f799a43bf9, size 524288; 36 changed bytes total: four code bytes at 120AD/120B8/320AD/320B8, 32 dependent checksum/mirror/header bytes. All 10 outer CRCs and two W1 inner checksums independently verified via existing W08 builder; configuration and unrelated bytes unchanged. No-op image equals original byte-for-byte; two repeated in-memory builds byte-identical including report; six negative manifest guards reject wrong expected bytes, SHA, duplicate edits, single W2 bank, wrong mode and approval status. Original archive unchanged. Local optional output was read back and native tests executed on it; no image, private log, or original/decoded code committed. No hardware I/O or release approval.

```sh
python3 research/recovery/classic/qualify_identity.py /owner-local/binaries_only.zip --builder-root /path/to/W08-pinned --emulator-root /path/to/emulator-pinned
```

This invokes the existing builder, not a second packer, with pinned Git blob guards; compiles independently authored C tests against unmodified emulator core and deletes temporary raw files. To reproduce the actual experimental image locally, use the existing W08 nas-classic CLI with identity.json and a new private output directory; do not flash or publish it.

## Native execution

Earlier W02 probe_matrix.py rerun PASS 900 cases, 144/96/0 synthetic oracle mismatches. New native test uses actual W2 original and generated binary, both flash banks, four register banks, both logical LUNs, both injected bijective maps at IRAM4A/4B, all four binary TRIM flags, nine RPM values per disk (0,1,2,0400,0401,5400,7200,FFFE,FFFF), zero/A5 response prefill, normal mode 0E and alternate mode 00. Starts by executing actual mapper 55D1..55E4 from synthetic UASP byte 780D, then B1 response 2096..20FA. Strict bus allows only explicit mapped read bytes and response writes, traps anything else. 82,944 cases (both original/candidate), 3,195,136 executed instructions. Normal mode stock 14,400/20,736 discrepancies against injected physical-port table, candidate 0/20,736. 41,472 alternate-mode executions (both variants) equal; alternate mode deliberately unchanged. Eight TRIM consumer instructions in both W2 copies remain byte-identical including UNMAP gate; this proves byte preservation, not physical port correctness of UNMAP. Native assertions all pass. Not full firmware, no DMA, physical IRQ, USB/SATA transactions or device timing.

Limit: reserved RPM encodings 2..0400 and FFFF pass through unchanged (6,912 candidate normal-mode cases). This is not a standards-normalization fix. Stock TRIM path writes low byte only; high byte can retain injected A5 in this isolated fragment, not proof actual response initialization is defective. Full B1 packet initialization/other modes and physical port table producer still open. Fresh exact MOV DPTR immediate scan: no literal 4C00/01/02/03 or 37B2/37B3 in either decoded W1; W2 only 20DA (4C00) and 20D2 (4C02) direct references, both reads. Prior raw 92FB/7151 hits are not direct DPTR immediate loads in observed context. Indirect/computed/ROM/MMIO producers still possible. Do not equate synthetic map with actual physical SATA topology. Do not promote EXP01 until independent W02 review and evidence of IDENTIFY Word217 provenance and valid port mapping. Do not change TRIM consumers without W03 review.

## Always On: separate ATA-command route from automatic idle

New read-only original W1b0 examination: 0DFD checks SFR B9; nonzero 0E04 loads SFR BA into A and calls 7CE6 at 0E07. Exact inline target16/key8 table at 0E0A..0E9D, 48 entries and default 1633; E0/E2 ->1208, E1/E3 ->11F9, E5 ->11E1, E6 ->128A. E6 target calls 17F8/A8D1, prints ATA_SLEEP through 9CEA at 1294, calls 2277 (F7A9=1), writes candidate indexed EB57+SFR9B state 08, B1=09, jumps 1636. This is a command dispatch path, not proof of an automatic idle timer or HDD rail transition. test_sleep_dispatch.c executes actual dispatcher 7CE6 with injected ACC and pushed return address 0E0A; all 256 opcode values x four register banks, 1,024 cases, 508,192 instructions, exact target and stack restoration; no MMIO permitted, stops before handler. User policy forbids unwanted automatic power/spindle off, not false completion of an explicit command. Do not patch this switch yet. A939 logging-only direct effects under stub; 9A62/9A9F common reset path, FCD8 overloaded; physical semantics unknown. Vendor standby configuration lead Phase21 SetStandbyTimer group/subtype08, 10s units and zero disables in donor guide, but target NVRAM mapping unknown. Need trace target timer policy producer, origin of B9/BA and scheduled callbacks, actual rail/PHY/ATA separation; W06 measure electrical controls only with approval.

## Next bounded checkpoint / release

1. W02/W01 prove RPM producer and LUN/port map initialization, including empty/reversed/mode and reserved values; review candidate and propose normalization if necessary.
2. W05 trace timer service and unsolicited opcode production, rail GPIO and reset distinction. Do not suppress watchdog or recovery handler.
3. W05/W07 use actual fault/cleanup path with independently modeled queued I/O, isolate other port; W04/W03 separately close FLUSH/FUA/cache and UNMAP. Error must propagate without stale command replay.
4. W08 integrates only independently reviewed manifests, compares combined image and rejects overlaps. G0/G1 structure and bounded G2 evidence only; full G2 and physical G3–G6 open. File rollback uses verified original; device recovery not tested. No production release, hardware operations, merge, or original image publication.

## Subsequent checkpoint (2026-12-02)

[EXP02-HANDOFF.md](EXP02-HANDOFF.md): separate No Auto Standby candidate plus composed EXP02, tested source c85b13b8fa574c5c6e6902007c19094e2249c931, report c7f53c15e3fcb3eeb7fbf9c5867498d9c406039e. 204800 timer executions +64 tail +64 route per suite, 1664 stock scheduled cases prevented by candidate; combined identity regression identical to EXP01. No complete Always On or release approval. Continue USB loss/rail and independent recovery, timer reporting and physical mapping review.

## Parking preservation checkpoint

[EXP02-PARKING-HANDOFF.md](EXP02-PARKING-HANDOFF.md), report c343ebb6d8c8f7586ab40b4cc932771ffa1b7c6c, tested source 4261d68c2422a0c45be5cdac4d73ebf04f119623. New acceptance rule: preserve explicit stop and normal parking on physical USB removal; no blanket-disable of disk head unload or protective paths. Actual packed EXP02 native 28,816 pairs, three deliberately broken packed negative controls rejected, 48 W2 spans and both W1 windows identical. Bit4-clear signal skips stock auto timer already. Physical detach-to-park completion remains open at DF21/E8/IRQ and W1 shared control. EXP02 hash and patch unchanged. Continue independent recovery and parking end-to-end before release.

## ABI8 taskfile checkpoint

[EXP02-ABI8-HANDOFF.md](EXP02-ABI8-HANDOFF.md), report 3dbd0517492c2235cb240b775cc4b5b50e33b4b9, tested source 140ee8214c70278eb0050b037926a6f89a335a66. Fresh emulator HEAD 0411bf74863f1480d16f8d2750a469770437d119 pinned, all previous four suites replayed unchanged. New 11,264 actual native pairs incl staging/readback to strict E8 trap, completion/error/timeout branches and CBAD cleanup, four valid-CRC negative controls rejected. No physical completion. CBAD preserves queue count and pending pointers locally; next follow queue producers/consumers and D695 reset, prove E8 and detach-to-park; do not assume stale replay. No new firmware bytes, EXP02 unchanged. Recheck live emulator HEAD before each checkpoint and record tested pin.

## ABI9 continuation stack checkpoint

[EXP02-ABI9-HANDOFF.md](EXP02-ABI9-HANDOFF.md), report e36c4c19bf9533103a9f223247a82890861028c5, tested source 6558de9b6d4af02a41be8a42fda749286134f4d1. Fresh emulator HEAD fc689dda5c1cd5aed792ffe8a16d839095659054 pinned; prior five suites replayed unchanged. New W2 stack/recovery 1088 actual original/candidate pairs, 395456 retired instructions, four negative controls rejected. AD44 clears all local disk states and queue, DB95->8618->7F5D->D883 empty stack verified (explicit event fixture). Conditional stale callbacks possible if reinit omitted (96 synthetic cases), actual reachability unknown. No firmware changes; next distinguish per-port vs common reset event producers, preserve detach/parking and durability. Check live emulator head before each stage.

## Shared reset event checkpoint

[EXP02-RESET-EVENTS-HANDOFF.md](EXP02-RESET-EVENTS-HANDOFF.md), report f0c4f4497837fa4098383347f2922f7782bef708, tested source e50c79ba4002ba1cc166e041f40aa32eed8c5ea4. Six direct W2 DB95/DBA1 call signatures, five nonboot callers also invoke AF33 shared descriptor initialization. Original IRQ 0043/8721 produces 35B2/35B3, verified 19072 original/candidate pairs, 2139200 instructions, four negative controls rejected on ABI9 fc689dd; positive replay identical on ABI10 ec7a7e6 (advanced mid-task). No ordinary ATA timeout-to-common-reset proof, no physical mapping/parking, no new firmware bytes. Next W1 per-port error/completion markers, 721D interior gate 72C8 and physical context mapping. Preserve parking and durability.

## W1 FD failure checkpoint

[EXP02-W1-FAILURE-HANDOFF.md](EXP02-W1-FAILURE-HANDOFF.md), report 116bd008fbed45fe319e8e33c20a889d64b0b031, source 3f9bb9b023fa4cbce33b508e74aba533741f2e91. ABI10 ec7a7e6 pinned. Actual A430 AD99 failure -> four consumer entries write ADA7 -> four independently entered gates reach 9A62; separate 76A6 selects local 76BC failure. 10368 pairs, 935040 instructions, four decoded negative controls rejected. Scheduler routing/physical port and actual recovery unproven. Next callback installation/scheduler and 9CB1/A6 selective cleanup; no firmware edits, preserve parking/durability.

## Narrow selective-recovery eligibility checkpoint

[EXP02-SELECTIVE-HANDOFF.md](EXP02-SELECTIVE-HANDOFF.md), report a943a6755ef0a5b036ddade7d8cdf2d262ae7afd, tested source 9837736b68e2a3e22a33ca1b97f2f8e7d2138ef8. Latest ABI11 5747308 used for 256 AD3A/9CB1 gate cases and eight A6 initialization traps; 14592 instructions, three negative controls rejected. Prefix unlinks selected node; subsequent common-register effects remain unqualified. A6 initialized B4 at W1b0 6C74 and W1b1 147D, physical selector semantics unresolved. No firmware change, no packed rebuild this turn after workspace loss. Classic scope restricted to minimal original-code patches, not full reconstruction; preserve flush, explicit stop and USB-removal parking. Next qualify a single specific failing call site or retain original reset if unsafe.

## EXP02-R1 current power-page checkpoint

[EXP02-R1-HANDOFF.md](EXP02-R1-HANDOFF.md), report 514d1cce008e0f667f2f040446ef4df8e03c6d65; tested source cd3cec8bfa45c0714b4455c1aadaa24b70ebcc6c. Optional R1 adds only W2 3E45 5401->5400 (one byte per copy), current reported enable bit matches fixed auto-standby bypass. Actual packed R1 SHA256 015f006652e1de8135850acb1113c5889b7ae01477aabd80386ffa0decab7491, 12 code +32 metadata bytes. ABI11 03b1a03 core unchanged at cbbffb4; 147456 triples, 167362560 instructions, identity/timer/parking regressions and repeat reports PASS, three CRC-valid mutants rejected. Current reporting only, no MODE SELECT/default/saved policy change. No safe selective reset patch; retain stock recovery, physical parking and G3–G6 open. W08 review R1 independently of its EXP04 UNMAP candidate.

## EXP02-R2 fixed automatic standby policy

[EXP02-R2-HANDOFF.md](EXP02-R2-HANDOFF.md), report 7d36c1cb07629f9afd085b74507b93ad15190722; tested source 1632870ecd6b2a8efb67e4f0fede915d4be9a528. Optional R2 adds W2 0A9F 540E->540F, 3E3B 7401->7400, 3E63 5401->5400, rejects enabling timer via existing local invalid parameter path and reports fixed disable policy in four standard MODE SENSE views. Saved report not necessarily literal EEPROM, interval and configuration unchanged; compatibility review required. Packed R2 SHA256 b7848fadc4d1620a6ff61d0ad816d602d3cd7c078b6b996825b4a5b0c9b59dcf, 18 code +32 metadata bytes. New core cb7bab7, same blobs 01c7e5d. 245760 parser pairs, 147456 page triples, identity/timer/parking regressions, repeat reports PASS, three CRC-valid mutants rejected. No physical park proof, recovery patch or hardware. W08 review R1/R2 independently; next prioritize actual behavior and minimal patches, preserve stock recovery until justified.
