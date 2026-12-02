# Current status — 2026-12-02

Research only. **No approved image, hardware validation or target firmware release.** Original baseline hash unchanged. The live task queue and pinned checkpoints are in [WORKSTREAMS.md](WORKSTREAMS.md) and [coordination/manifest.json](coordination/manifest.json).

| Stream | Latest recorded state | Next |
|---|---|---|
| W01 | Window1 reversible codec; Phase16A/B host C and 362 unresolved global W1 MOVX; W2 residual 286 unknown bytes plus 842 orphan candidates | ROM, physical map, target toolchain/ABI; context-sensitive analysis |
| W02 | 900 synthetic cases; branch+index candidate matches injected RPM | prove RPM provenance and actual port mapping |
| W03 | UNMAP bounds and high-LBA finding still open | port, bounds and completion proof |
| W04 | FLUSH gate traced; cache and FUA candidates | durable completion and order, hardware evidence |
| W05 | incident documented; W1/W2 guard and reset candidates | independent port recovery, rail semantics, error integrity |
| W06 | blocked | isolated recovery rig and explicit approval |
| W07 | baseline tools; emulator E2a in #15/#16 | real input comparison, explicit IRQ/ROM/physical map, integrate tests |
| W08 | offline guarded builder | W1 inner checksum, common integration verification; G0–G6 |

The original and all experimental code remain separate from deployment. Native C/ASM reconstruction is a parallel research goal, not a replacement for validated recovery or release gates. Host compilation is not 8051 compilation. See [artifact inventory](ARTIFACTS.md), [workflow](docs/workflow.md) and [findings](docs/findings/INDEX.md).

Historical status remains available in Git at db5264c15f0b27717d10fb68461862c2f5b2a668. Current snapshot is dated; live branch heads and issue handoffs are authoritative for subsequent activity.
