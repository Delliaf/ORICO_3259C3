# Phase 23J.3c — IDENTIFY context extraction 190B..1992

Parent 43d0507a7b2592510398b22b7c380f988437a8b3. W01 #1 / PR14; no DIAG/sibling modifications. Same verified owner-local Phase16 archive (444/444), exact Phase15 lift and matching independently acquired Flash passes as REPORT_23J3B.md. Assigned ATL worktree unavailable; no lifecycle action. Host GCC/Python fallback.

## Contract
- 190B..1928: read XDATA3513, copy 16 bytes 3614..3623 to 3F18+16*(context & 15) using AB00, then 8827 swaps each adjacent pair in-place, rereading context three times per pair. Source ATA IDENTIFY region corresponds to part of serial-number field, not evidence of full serial or accepted physical transaction.
- If XDATA34F7==0, 192E..194C copies 24 bytes 3636..364D to 3E38+((24*context)&255), then 8503 swaps pairs. The original drops high MUL byte; do not silently widen this address calculation. Source corresponds to initial part of model field; no full field claimed.
- 194C..1992 clears 3FA6+context; sets it if 3699.bit0; clears again when (7CFF&3)==2 and 34A0>=3, rereading context on the latter branch. Physical meaning of this gate not asserted. No 37B2 or 4C00 access in this bounded path.
- Original helper AB00 masks EA then restores it; normal entry DPS0 and final DPS0, stack depth and EA preservation checked. C adapter models logical ordered XDATA operations only, not instruction-level interrupts, scratch register ABI or target timing.

## Reproduction
4608 host comparisons (2 banks x 4 PSW banks x 9 context values x 2 skip x 2 flag x 4 mode x 4 limits), 410976 ordered reads, 265248 ordered writes, 6067296 executed translation steps; all passed. Both Flash runs produced identical JSON. Two negative controls rejected: widening 24*context (first failing context11) and changing >=3 gate to >=2. Context values outside actual physical ports intentionally tested for original arithmetic, not asserted reachable. Exact tested Git blobs: jm_w2_identify_context23.c 5fe5eee12c979a2419e226d284c8fe4c0757a3c7, w2_identify_context23_test.py a2995ee1061cea0417801693b2ed04daa4e876f4, w2_identify_context23.json 2a12edbcd92a8b63f5c96b85c891b5ca025553f0.
    python3 research/boot/phase22/w2_identify_context23_test.py /owner-local/phase16 /owner-local/verified_flash.bin
SDCC, native emulator, Ghidra independent replay, target link NOT RUN. No firmware patch, hardware command or release.
Next: full 5CCB bodies and continuous callback execution with explicit TI events; locate actual RPM writer and fresh valid IDENTIFY DMA/IRQ producer. Then bridge 1992..1BAF and response continuation.
