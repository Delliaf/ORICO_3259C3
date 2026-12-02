# W05 — original IRQ producers and EC1A/F69D ring (ABI15)

Issue #5, PR #11, parent 78a71bf9046f09194dc53c368761ced20e494fab. Tested source 8d3db5f6499d9751d18b82a995a5d34fb59687d6. Classic only, no firmware edits.

## Pins and scope

Read main AGENTS / ARTIFACTS / WORKSTREAMS unchanged, previous W05 handoff, W01 Phase23B a1909d841e0d292902e6c227b615d5108342bddd, DIAG contract, Ghidra W1 startup 0ad6e2b2654a0d7f4f6686966fc7be5131bd762d, emulator E4A STARTUP ABI15 9a2e11989e153f89d28786cb4c50614d361ae97a, W08.13 e735fda3c852d148d35bf0e31c448bc1adb5b891. Final recheck W01 advanced DIAG2H 1102591c2efa225bc0c09e11721ab3ef3d1ab575 (Phase23B unchanged, coordination summary read); W08.14 8c980dbede547b9edfe413675d2d1d0435f0a213 reports EXP05 separate startup/stack qualification, not used to compose R1. Emulator and Ghidra pins unchanged. W01 already established four F69D writes and eight immediate anchors, initial producer unresolved. W05 tests use exact original callback ring not full startup; no overlapping reconstruction. ABI15 core blobs cpu.c 869e3277aa83a5784eafd71ac6482cec049865c9, cpu.h 7b5c698ab8d9ae2db1d7fd9789f89308b749de8a, w1_cpu.h 6531553378c6b952ba20e4a86b016140fcd49eb8. Existing own scratch /workspace/w05-power-recovery-06, no sibling changes. Archive original SHA and W08 packer pins verified by existing qualifier. Raw SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. R1 exact prior SHA256 015f006652e1de8135850acb1113c5889b7ae01477aabd80386ffa0decab7491, 44 changed bytes, config and decoded W1 identical. No image export.

## A — USB configuration producer and IRQ hold latch

Original W2 2CED..2D0C tests decoded setup fields 35C0=0, 35C1=09, 35C4/5=0, 341A/B=0, jumps A48F. This matches standard USB SET_CONFIGURATION request layout (local decoded tuple, not proof actual host delivery). A48F uses 35C3: zero ->3413=0,35B5=0, calls7448; one ->3413=1, bit00 set yields35B5=3 then BCBB; bit00 clear reads0000.bit1, writes35B5=1 or2, calls7448. Other values ->35B4=FF. Only bit00-clear configurations 0/1 and both 0000.bit1 observations executed from2CED to7448 entry, then explicit IRQ on same CPU with setup frame pending. No completed setup transaction, no physical USB mode inference. 32 paired fixtures: 16 configuration1 enables subsequent hold-latch event,16 configuration0 blocks. This separates transport configuration evidence from spindle or rail behavior.

Actual vectors:
- W2 0003 ->976A reads000E/000F, ack000E=80 if bit7 set; only if 35B5!=0 sets IRAM bit72 and75 at97C5/97C7 and logs U. 000F.bit0 (if earlier higher-priority flags absent) ack000F=1, clears bit72 at97AD, logs L.
- W2 003B ->6E5D reads5004/5005/5006. With isolated 5005.bit4, ack5005=10, sets72/75 at6EFA/6EFC, logs U; isolated bit7 ack5005=80 clears72 at6F0D, logs L. Actual RETI executed with explicit IRQ context. These are local status/ack instructions; W1C or actual source not modeled.
- Original foreground6A76 invokes existing callback via5AE6, if bit75 then7660. With other priority flags absent, 769F selects76EE or76B5 according bit00, both call DC55. 24 accepted IRQ fixtures reach strict E8 write trap atDC55,8 gated-out return; original/R1 equal. No E8 bypass; ABI15 startup permission is PC-scoped A968, does not cover DC55.

Separate post-E8 entry fixtures: after actual IRQ sets72/75, execute76F1 or76B8 as independent local entry, not fake successful completion of DC55. Both set C746 via DADF (7E20=5A) under bounded idle/priority fixture. Explicit external expiry 7E20=0 then C746 ->D5DA ->C428. If actual second IRQ clears72 before C428, later721D with no new 35B3 event and polling statuses zero invokes shared AF33/DBA1 reset, clears shared queue/three state entries. If no clear IRQ, retains state. New polling observation000F/5008/5009=0 explicitly supplied; flat bus not W1C. 16 reset/16 retain paired cases. Actual bit72 software producer/consumer now linked, no arbitrary bit72 assignment in new test. Host power request, IRQ physical cause, detach-to-park and real fault linkage still unproven.

## A — F69D cannot self-start in tested startup ring

Execute original A5D4 (root E7D9/ADA0), A999 (F69D=32), 6D0A (F69D=0, register writes and 97D7 actual insertion EC1A/AD44, token AC0F). Both FC03 equality branches, four register banks, actual ring links verified. Initial SP5F per ABI15. Start 93C3 foreground, each real loop turn pushes own return and chooses predecessor; no manual callback selection/frame between turns. Six turns after init with zero F69D retain AC0F. Explicit nonzero observation permits AC0F, which clears F69D and installs A0FB. Six more turns with zero retain A0FB; second explicit nonzero observation allows A0FB, writes F3F4=0 and F69D=19, installs7DC5. Then:
- With EC8B=0,F311=0,ECAE=0,F69D nonzero,7E4E ->7E73/5991 writes F69D=19 and EC8B=1.
- Same branch with F69D explicitly zero does not recreate a nonzero value.
- With EC8B=1 and F2FC/F211 nonzero, actual scheduler reaches9A62 after clearing FCDA.bit7. Stop before reset.
Thus four known literal writers do not explain independent recurring nonzero source: startup32 is cleared, AC0F clears, A0FB/5991 require existing nonzero via these observed routes. Not proof absence of dynamic writers, hardware ticking, ROM or all ring nodes. W1 SFR97 is only scoped startup latch, no physical meaning. W1 TX logger stub only. No safe F69D patch: bypass may reorder modes/parking or defeat real readiness.

## Results and reproducibility

96 W2 pairs /41496 retired instructions both images (32 config producer,32 IRQ->foreground,32 separate post-E8 chain),24 W1 ring cases /408 actual turns /16712 instructions,288 zero-wait turns,56 explicit F69D observations including 8 zero observations,8 refresh,8 shared-reset entries. Repeated outputs identical. Seven negative controls rejected: four CRC-valid both-bank W2 changes (configuration value, IRQ set, IRQ clear, foreground gate), three decoded W1 gate inversions (AC0F/A0FB/refresh), never exported. Strict GCC C11 warnings as errors. Initial nested main include compile failure corrected by using unchanged base reset fixture directly; all final tests passed. No full upstream suite/Ghidra replay or old full W05 preflight rerun. R2 not freshly replayed here; remains separate.
Exact new source Git blobs verified against tested bytes:
- test_irq_suspend_abi15.c 3f1318eedbc48b963e501a56428c798bee8f6ccb
- test_f69d_ring_abi15.c 4c44d75c168dc22a55d68091d7a9e7b388f4fbce
- qualify_irq_ring_abi15.py 6241778c84203ba615e6fcd128c4e6bc00e40a55

```sh
python3 research/recovery/classic/qualify_irq_ring_abi15.py /owner-local/binaries_only.zip --builder-root /path/to/W08-e735fda --emulator-core /path/to/ABI15/emulator/core
```

## Decision / next

Do not patch bit72, SET_CONFIGURATION, F69D, shared reset or 50EC based on local evidence. Current 50EC literal-anchor review also finds writes 04/01/00 in other USB-related paths and bit7 set at C494, not established physical power control. Prior wait loop remains a blocker. Next integrate actual W2 startup/USB transport as emulator advances and prove bit72 event provenance and safe E8 continuation; investigate independent source of F69D and W1 per-context flags, coordinate actual ATA failure completion chain with W01. Preserve explicit park/STOP/FLUSH, all protections. No new firmware edits; EXP02/R1/R2 unchanged. No physical parking, HDD rail, root cause or independent recovery proof; G2 partial/G3–G6 open. File-level rollback by verified original, no physical restoration drill. No hardware commands, merge, or release approval.
