# W05 — abort response ownership and global side effects (ABI15)

Issue #5 / PR #11. Parent 040fe1108a97ca7d553f9e3f453ee1ecf5376460; tested source 68b71d0a1048396e0a4c0022eca922744aa29f78. Classic only; no new candidate.

## Inputs and coordination

Reused own /workspace/w05-fault-07 in orico-w01-phase21; verified original and R1 SHA256, qualifier rebuilt from original archive with pinned base packer and strict source blob checks. Baseline 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f; R1 015f006652e1de8135850acb1113c5889b7ae01477aabd80386ffa0decab7491,44 changed bytes, config and decoded W1 identical. ABI15 9a2e11989e153f89d28786cb4c50614d361ae97a unchanged. W08.14 8c980dbede547b9edfe413675d2d1d0435f0a213 used; recheck W08.15 2864602a4a844fe493950ebdee853c184c2d10ac base packer three blobs unchanged. W01 initial Phase23C 3bbf3f836630fee150888172e449dbf5dc8d684b; latest Phase23D 84ed3d5dc1eb173b3c223112f867d2959d1cd829 handoff now shows real RW6/10/16 taskfile staging and explicit error boundary ABFF, not physical completion. Ghidra initial 5448a6f3b3ea4385dae06490b86ed0a52629775b, latest ed7c0b1eacfdb84e2cc23238d9442cf0eaa988b0 handoff (W1 RAID transfer fragments, strict SFR boundaries). No full upstream tests rerun. W08.15 CODE-data alias/exposure blocker potentially applies to earlier Classic modifications too: actual MOVC source ranges still need proof; no fresh evidence of R1 regression, no claim of qualification. Coordinate this with W08/W01; do not compose EXP05 or Native.

## A — actual single-abort caller changes shared state before preparing response

DD7C schedules 9C0D into5C:5D only if bit10 clear; busy returns with old pointer intact. Actual 6A76 dispatcher follows that pointer after RET DF58 as first callback and bit0F set. 9C0D checks D95D/D503,4B06 nonzero,3600 bit7 clear; selects tag3600&31 and state1 or2; actual C11F with R7=10 clears 6387 via helpers, pulses6920, clears7019.bit7, sets5056.bit1, B18F forces3513=0,3514=10, bit7E and bit10 set,34=0,6C:6D=DB3A. DB3A/DB47 delay into AA9E static only here. Thus this caller is not simply a local command cancellation. 9C64 calls A178 with bytes3602/3603 (fixture41/40 and bit02 selects code15 or23), CCAC writes local3488+IRAM40. 9C6C calls9A64 using actual saved4B0F.

9A64 selects3FE3+8*tag and writes3FD0=70, calls5618. 5618 fetches response identity bytes from descriptor+2/+3 into3524/5, error index from3488+IRAM40 into3521, clears3522..3543, prepares header3522=03,3528=02,3531=12,3532=70, copies actual three table bytes from5BEB+3*error into3534/353E/353F. Stops at DC55 E8 strict trap with stack56C6/9A83/9C6F. No descriptor released yet, no host reply delivered. Selected descriptor identity and error-context selection are independent inputs in these fixtures. Matched and differing IRAM40/780D contexts both produce same tag identity and error from IRAM40; physical mapping/reachability of differing contexts unknown.

## A — cleanup reselects context, not proven to belong to tag

Separate explicit post-response entry9A83, NOT continuous execution across E8/002E or proof successful host completion. D853 uses780D.bits7:5 -> IRAM40, callsCCAC with R7=0; clears3488+new context. Then9A64 clears selected state and sets its next byte FF, B69A/B69E reads descriptor+2/+3, writes780A/B, CFF4 tests781B; B6A6 independently selects780D.bits7:5 and decrements41E3+context, D517 clears780C/sets780D..F=FF,7808=1F. Final4B07=FF,78E5=80. Neighbor state2 retained in tested aux+4=0 cases, no follow-on descriptor copy tested. If IRAM40 and780D differ, old error remains and other error record is cleared, other context count decremented. This is a concrete synthetic counterexample to unconditional replacement of D6A7 by9A64, not a proven physical-port corruption or root cause. Need demonstrate actual ownership and atomic stability before considering narrow patch.

## A — scan is global, not per-port

Actual9F3B checks D95D/D503 and scans32 descriptors at3FE3+8*index, state2 only. With tags7 and31 active, first response prefix reaches E8 for tag7; D853 with R7=29 reads780D before preparing response, overrides IRAM40, error29 appears in selected context and header70. Second descriptor remains at this boundary, no continuous multi-abort replay. With no state2 and one phase1 at tag7, real scan reaches9F7B loop and writes every index0..31 into7806 then read/mask/write780C&F1. Ordered bus trace verifies all32 selector writes and32 masked writes per variant, phase1 descriptor remains in software. Stop at9F92 before531A global response staging. Flat bus readback not a per-slot hardware model. No evidence that physical operations of second HDD remain intact. Global scan and shared staging are unsafe as universal per-port alternative.

## Executed qualification

344 pairs:192 actual single abort prefixes (96 matching and96 differing synthetic IRAM40/780D values, tags0/7/31, direction0/1, both banks,4 register banks),32 scan first response,96 separate post-response,16 busy gate,8 global scan tail. 231184 retired instructions both images per run. Strict C11 GCC warnings as errors; exact CPU/SFR/XDATA and ordered bus comparisons. Strict E8 failures preserve CPU state; no fabricated completion. First development run stopped on missing whitelist3514, added observed explicit register; final qualifier passed twice identical. Eight CRC-valid negative controls rejected: response context, cleanup context, descriptor release, scan phase, response code, global selector, busy gate, scan clear mask. Exact new blobs match tested sources:
- test_abort_owner_abi15.c b898b47f5d2a5156323baaccc86fd0ab775ff8f5
- qualify_abort_owner_abi15.py eefe8d5ed9349abd70c551f08bcf44909b1a9847

```sh
python3 research/recovery/classic/qualify_abort_owner_abi15.py /owner-local/binaries_only.zip --builder-root /path/to/W08-8c980db --emulator-root /path/to/ABI15
```

## Decision / next

Reject unconditional D6A7->9A64/RET or removing phase guards. Prioritize new W01 Phase23D actual RW error path ABFF -> ABD3/B085/DCC3/A178, tag/LUN and hardware selector provenance, prove correct terminal failure and preservation of healthy command before any narrow patch. Investigate actual MOVC source exposure to existing Classic edits with W08. R1/R2/EXP02 unchanged, no R2 fresh replay/full preflight, no physical parking, rail, failure causation, release or independent SATA recovery proof. G2 incomplete/G3–G6 open. No real device commands, merge or binary export.
