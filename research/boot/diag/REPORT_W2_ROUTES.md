# DIAG — W2 indexed dispatch and literal callback provenance

2026-12-03, PR14, continuation of 051f5c2. Parent 371c0b3bb8409f4c6c8b8fc2e4d0f349c933f4ab. Same exact original, local Phase16 and byte-stack subset as preceding checkpoints. No ATL, CI invocation, private transfer, firmware or hardware action. Classified boundaries include additional410 orphan instructions (not promoted to reachable roots).

## All nine indexed tables in the classified W2 graph

Actual original prefixes for DF/3C 0C69/0F94, 1BB4,4397,5DB6,7729,7FFD,81B3,9537 tested all256 selector values x4 PSW banks. 95 table entries total, 380 computed routes and8836 default routes out of9216 cases. Every table LJMP and default target is a classified local instruction start. DF/3C increment3508 with 8-bit wrap and re-read it; local DEC recovers original index. Others use XDATA3513 or direct IRAM41/46 with the respective modular index offset. Exact jump-table entry address and final destination checked, no target-body execution. No external/ROM target demonstrated. Valid index routing does not prove a valid device state or host-accessible path. No interrupts between counter update and readback.

## 5AE6 callback origin and frame

Eight classified LCALL sites. Actual prefix copies originating high/low pair to temporary pair and R2:R1; LCALL pushes continuation, 5AE6 copies R2:R1 to DPTR, clears ACC and JMP at5AEB without popping return. Unlike 5A62 and 5AB9, the callee sees ordinary LCALL return frame. Six originating pairs 54/55,58/59,5C/5D,60/61,68/69,6C/6D. Exact adjacent high-low immediate producers count55,55,41,27,64,146 =388 incl14 additional orphan candidates; every literal destination classified same-view instruction. 3984 producer/caller prefix cases: each literal writer for each compatible call, four banks, SP60/7F. Execute original producer and caller prefix on same CPU but do not claim chronological or feasible path between them; stop at target. IE unchanged, exact two return bytes retained, no XDATA read/write. Upper IRAM modeled for SP7F. Dynamic writes, unpaired stores, interrupt tearing, stack mutation and actual lifetime still open. No unrestricted jump testing.

## Combined scope

All13 classified W2 computed JMP sites now have a bounded mechanism witness: 9 indexed (here), 5A78 inline constant and5AD3 16-bit selector (051f5c2), 5AAD 8-bit selector (previous W01/DIAG/Ghidra replay), 5AEB literal callback (here). Not all possible dynamic destinations proven; unknown code or overlays can exist. No proof Mask ROM absent or direct USB CPU diagnostic access. Useful decompiler contracts: inline data vs true executable boundaries; distinguish stack-consuming helpers and tail dispatch preserving caller frame. Ghidra/native independent replay of new sources pending.

## Reproduction

    python audit_w2_routes.py /owner-local/Phase16 /owner-local/verified_flash.bin > result.json

13200 scenarios/run, two identical exit0 runs using distinct identical physical backup files. 97752 instructions,5120 XDATA reads,2048 writes; exact source SHA256 f4adc4a05fdf3f33c68fa822b80e4a6f9c979f5bb08a15816414ae48e3db9575 and result SHA256 027e1fafa84cc7f706ecca9bb004ae34f95328eded12774035769788f1996edc; Git blobs 92bc90287eab33c97ebb3f3abc77dca5261d4050/fe93a02cf97e411de8bacdf7bbe105731f1aead9. Initial interpreter boundary allowed default JNC to enter807E; corrected to stop at default before two final runs. No new firmware, physical transfer, release or arbitrary memory operation. Next focus dynamic callback producers/IRQ ownership with W07 and physical map/ROM or read-only trace feasibility; use these contracts rather than duplicate finite matrices.