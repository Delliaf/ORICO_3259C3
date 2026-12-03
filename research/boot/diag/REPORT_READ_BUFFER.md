# DIAG — W2 READ BUFFER local response and address/length contracts

2026-12-03, PR14, continuation of FF checkpoint c4b8bde. Original physical 0.2.1 flash hash and duplicate W2 verified, exact Phase10 VM unchanged. No new hardware operation, release, proprietary data or live transport implementation.

## Local original execution

1064..10AD fixed response route: 4-byte staging constant at3A00, IRAM41=4, declared length4. If high/middle length bytes zero and low<4, replaces declared length with low (including zero); other tested values return through12B5 after staging without setting an additional error in this fragment. This is not a claim about successful transfer or SCSI compliance. 2304 scenarios (high/middle independently 0/1/255, all256 low). No full state0 ingress or D283 prerequisite included.

1143..1189 takes three prepared address bytes to3480/347F/347E; when boolean selector35E1 and4FF8 match, adds2 to high byte only, wrapping at FF, otherwise preserves. Stores continuation48EA in342A/B, sets bit16, IRAM46=5 and state3508=7. 1536 cases all256 high bytes, bank0/1,4FF8=0/1/255, fixed nonzero lower bytes. Consistent with alternate 128KiB region selection, not physical bank selection proof. No actual SPI call.

118A..120B short nonzero-offset path: copies low16 length to341C/D and all three address/length bytes into working fields, schedules state8. All4096 short lengths, fixed nonzero address. Zero-offset path instead invokes C826, actual ordered1024 clears of3A00..3DFF, saves low16 length in IRAM37/38 and schedules state6; nine boundary lengths tested. No flash payload or CPU memory read asserted.

1243..1284 chunk counter: all65536 prepared IRAM37/38 values, nonzero stages min(remaining,1024), subtracts same and sets state5/continuation48EA/IRAM46=1. Zero restores original low16 length and sets IRAM46=4, not a physical transfer completion assertion. No hidden overflow across the tested local arithmetic. Independent state entries, not end-to-end scheduler.

## Remaining hardware ambiguity

Mode1 state0 programs 70B0..70B2/70B6/70B8..70BA, including trigger sequence and status check70C0. Existing DIAG6i/3C notes document this as hardware transfer setup; target address space, directions, actual bus and read side effects remain unknown. Do not equate this with CPU direct/SFR/Mask ROM read. No physical requests added. Mode3 fixed reply not an arbitrary address reader. 3C differs from DF FA actual confirmed backup route; keep separate carriers in emulator/decompiler. 35CB SPI validation/checksum and downstream data completion still open.

## Reproduction
    python audit_3c.py /owner-local/Phase16 /owner-local/verified_flash.bin
73481 scenarios/run, two identical JSON outputs exit0. Source SHA256 ac24518a6c29a20fc456dddd8189f1b2c3188353d015b9e04262bce197333b6c; tested blob 1139af3326879077f0114d9b052c998fd7c8aa12. Result SHA256 a67b6f9789c171aae748dfb830a84b221c08d10058000da0cefcb1d41b43602b. Exact VM SHA256 814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e. No actual USB, SPI, native/Ghidra replay, IRQ or physical mapping test. Prior FF checkpoint contains governance and dependency pins. No change to sibling paths. Parent 9179c6de32536dfe3eb9704f678f43fade33685b.
