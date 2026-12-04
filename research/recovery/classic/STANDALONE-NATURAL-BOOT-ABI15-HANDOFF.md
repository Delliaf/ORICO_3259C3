# CLASSIC 021 — exact original versus historical standalone F07 on natural W2 foreground

**Date:** 2026-12-04. **Scope:** source-only CLASSIC #5 / PR11, follow-up after exact W2 source/caller results 019 and 020. Native machine-code study only, not EQ admission, real-time idle simulation, physical hardware observation or a new firmware candidate.

## Why this checkpoint matters to the first experimental flash

The historical standalone No Auto Standby image is already reproducible, original SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`, candidate `03dc56137b38034441e782400dd397e8341d7fa7f3ac0fe050fec2119c717d39`. The real code change is original W2 `6A99:20 1A 03` vs candidate `6A99:02 6B 37`, in both logical views (total six payload bytes, 32 metadata differences). CLASSIC 019/020 proves an *explicitly admitted* original callback can execute this edit and the two studied original caller branches reconverge. It does NOT prove that an ordinary idle event ever reaches the edit.

New CLASSIC-owned `qualify_standalone_natural_boot.py` executes **both exact images in the native original W2 CPU** from reset PC0000 without patch-site, callback, PC, SFR, IRAM, IE, reset/IRQ or mode manipulation. It uses only the **already existing** bounded original `LoopBus`/UART-completion profile and exactly two formerly qualified startup observation tuples `(config,status,XDATA0002)=(0,0,0)` and `(1,3,0x10)`, with two W2 logical banks. No additional event, MMIO region, alternative IRQ or timer assumptions are introduced. Input SPI ZIP and builder provenance are pinned and original/candidate are reconstructed *in memory*. All 7 additional EMU boot/foreground module blob identities are pinned along with the prior CLASSIC 020 helper's 12 EMU ABI15 pins. On the authorized permanent lab VM the source was run with `orico-run --heavy classic`, Python 3.12.3, existing native ABI15 CPU. The model's instruction ticks are **not wall-clock seconds** and do not simulate HDD spindle motion.

## Result: ordinary W2 model does **not** enter F07

Four paired boot comparisons × 64 complete foreground turns for each image, **256 turns per image / 512 paired image turns**. No re-seeding or separate manually entered callbacks; actual uninterrupted original reset follows code into foreground. Native returned CPU PC/entire 256-byte IRAM/all 128 SFR, modeled XDATA value map, full XDATA trace hash, UART event hash and per-PC tracking are byte-identical between original and candidate at 65th foreground root in all four cases. Both source versions generate software IE=84 and bit10=1 on the normal startup path as DIAG.8x independently reported for the *original* W2 model. Neither image executes original source chain 7702/DADF/C746, reconnect D2DB/BB21/6A76 nor edit address **6A99**, on any of the studied 64 foreground turns. PC7CDD and computed dispatch sites still run in native original CPU; therefore no difference here is **not proof** that the F07 patch successfully prevents a physical idle stop.

Two complete CLI invocations (each repeating the four paired original/candidate comparisons twice) produced **byte-identical reports**, SHA256 `752713d53cd1c525ea81655b29a9932051b2fd293c92ed85054caf1b4393b12a`, source SHA256 `8ae8831cad5e82bdfaeb6a66cfbced21761290f5aefc304006569cb15f44f3b9`, case matrix hash `f62f62df8c552dcd55522804fe7851d76743ed2048617cb622b5d9dcf950c762`. This is a new exact candidate-vs-original natural-reset differential. Existing original-only LoopBus setup is reused, not independently revalidated as physical silicon semantics. Engine repeats do not constitute independent engine cross-validation. No image was exported or flashed.

| Exact startup tuple | Banks | Original + candidate native retired instructions per session | Patch 6A99 hits |
|---|---|---:|---:|
| 0,0,00 | W2a and W2b | 47,251 per image | 0 |
| 1,3,10 | W2a and W2b | 45,549 per image | 0 |

## Consequence for first ORICO experimental firmware

**We have an exact standalone patch candidate, not an admitted first write.** Under ADR-0004 the physical EQ track does **not** have to wait for full original firmware reconstruction/EMU or a Native NAS Edition linker. But new 021 boot-state equivalence is non-activation evidence; it does not remove standalone G2 scope questions, actual physical idle/parking risk or recovery prerequisites.

Shortest approved experimental sequence **by stage, not by promised elapsed time**, under LEAD/AUDIT authority:

1. **EQ0**: LEAD collects exact historical baseline/candidate pins, 019/020/021 limits, bounded stock-only goals and board/equipment/containment scope (paper READY, not admission).
2. **EQ1**: DIAG/OWNER qualify actual flash identity/voltage/capacity/programmer wiring/access isolation with a separately reviewed bounded **stock-only independent programmer backup** plan, independent AUDIT admission recommendation and OWNER's *specific* permission; verified full owner-programmer backup matching original is EQ1 **exit**, not an antecedent physical achievement.
3. **EQ2**: separately reviewed/permitted stock original restore, full independent readback/hash, and demonstrated restoration reliability as stage exit. This independent G3 proof precedes **any modified candidate**.
4. **EQ3**: only after scope-appropriate candidate G0/G1/G2/G3, W08 exact export provenance/hold disposition, independent AUDIT review and separate OWNER approval; only no-production-media bounded physical trial. Afterward EQ4 observation and EQ5 disposition independently.

The board is owner-reported JMS561U QFN76 and PCBA-05-000-0456; flash is **not positively identified** (FM25004A/FM25Q04A possible), voltage/rail/net/isolation unverified. Corrected USB-command stock SPI reads are NOT external hardware-programmer full restore. External stock backup and physical restore were **not performed**. G0/G3 and four prior F03/F05 AUDIT blockers persist. No timescale can be inferred from native instruction counts or unperformed electrical/recovery trials.

## Next CLASSIC contribution

Continue original ingress/liveness with DIAG/EMU/W01/GHIDRA exactly as warranted by new evidence, and keep source-only candidate qualification separate from physical recovery. Critical unanswered question: real host/IRQ idle producer/condition that makes original stock reach 6A99 and permits evaluation of F07. This may require owner physical stock observation **later under separate stage authorization**, not invented XDATA events or continuing fake long-duration CPU loops. EQ1/2 physical and admission work is held by DIAG/LEAD/AUDIT/OWNER; CLASSIC code tests cannot replace it.

Exact technical artifacts:
- `research/recovery/classic/qualify_standalone_natural_boot.py`, Git blob `058d65e9fd1872010f499b3920a26b26c68f5649`.
- `research/recovery/classic/STANDALONE-NATURAL-BOOT-ABI15-RESULT.json`, blob `c1d5b82eb227b299a9ec453013281a57e085b716`.
- CLASSIC 020 imported helper `qualify_standalone_caller_liveness.py`, blob `ba2be389ba3303a4a724a47af70b14016c65b95f`.

No hardware commands, write procedure, power/flash operation, production drive, release approval or modified firmware image was produced in this checkpoint.
