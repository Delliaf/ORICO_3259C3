# DIAG.6k — CODE source contracts for original diagnostic and descriptor helpers

2026-12-03; PR14/Issue1; experiment pin 84ed3d5dc1eb173b3c223112f867d2959d1cd829; publication parent 84ed3d5dc1eb173b3c223112f867d2959d1cd829. Only research/boot/diag. Reorganized main af824d57fcc004bfb7fdcfd5e55e2f842b1e840e: AGENTS e21b5435332ff8ebbea2f72d0f669f4f80c5aa5b, STATUS bac65523be7528c2dc4c026f36f950be54ea281f, WORKSTREAMS 713a8c28557c41a41ebd261108889306bb4d8425, coordination/current.json 4897c7d56d0b37771a308a94877fb003f2340822, BOARD-20261203 4dcf6cd7cd4fab251d975701991b0a0544618225, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66 read directly. W01 Phase23D HANDOFF 5e0e1872405866f31c88a79bfb593433cd23dad7; emulator 46f0959e5d10329efa74ee113bb912de3888a92c HANDOFF 03354b9e72cf110eb8030e73fe2d9a2ed95e0cad; Ghidra ed7c0b1eacfdb84e2cc23238d9442cf0eaa988b0 HANDOFF 42dfc0558ab2d0985539772583f616d357072fdb; W05 afe753527e59cbefafbf0458211ff3a7acc4f2b2 and later 63950e1c9be64cf42cf509d1a61dba9f8207a1be preflight 8111d4d39d1d24fac766077c6790c7856cdeb9a6; W08.15 2864602a4a844fe493950ebdee853c184c2d10ac and W08.16 f00db7d7b5f867e643b2862644b45535073d898e handoffs read. Other workstreams report exhausted ATL credit; DIAG restored owner-local inputs in its own local fallback, did not start or use their sandboxes.

## A — original bounded CODE copy sources

Revalidate all 29363 recovered W2 boundaries (Phase15 assembly and Phase16 orphan ranges) against both equal W2 views. Every one of the 16 known direct transfers to AB1C exercised using actual local operand-setting instructions, actual copy helper, and explicit return/stop. 21 variants x256 seeds, register bank rotated by seed, dynamic destination fixtures where applicable. 5376 runs; exact ordered destination writes from original CODE, restored IE, DPS=0 and empty modeled return stack. XDATA at numeric source deliberately differs from CODE. No original data bytes in results. Some starts are internal prefixes, not whole functions; indirect entries and earlier context not proven.

| Call PC | CODE source and length (decimal) |
|---|---|
| 0082 | 580A or 581C,18 |
| 0452 | 5878,42 |
| 1F59 / 23DA | BDCA,8 |
| 213B | 5CC4,7 |
| 228E | 5BDC / 5BE1 / 5BE6,5 |
| 28EA | BDB2,7 |
| 3B2C | 5CAE or 5CB9,10 |
| 69DD | C3EA,2 |
| 69F3 / 6A06 / 6A1F / 6A38 | C3EA,20 |
| 83F5 | 001E,4 |
| 9D85 | C3D4,2 or22 |
| DAF6 | 6C0C,200 (tail jump) |

The result index contains 47 site/range combinations including generic readers below. These are bounded witnesses, not exhaustive reachable CODE ranges. No intersection of the reported fixed/descriptor source intervals with the four full W08.15 helper extents 59F7..5A0F,5A10..5A31,AB00..AB1B,AB1C..AB38. This is a conservative interval comparison only, not a byte-level actual packed candidate comparison, not approval of any changed image. Unknown direct MOVC, computed pointers, other source producers, IRQ, ROM and inter-window mapping still block global qualification.

## A — generic read 59F7

Ten direct transfers in recovered rows. Five literal pointer-setting paths to 03F8 produce single-byte reads from CODE 58A2/58A6/7DFB/57E0/58C8. Distinct original path 03E1 writes XDATA35B4=FF, jumps to03F2 without changing IRAM39..3B. Four synthetic incoming CODE pointers 59F7,AB1C,5712,DF64 demonstrably read their contents at03F8. This does NOT establish any of these incoming pointers is reachable in that context or host selectable. It proves that the local branch alone imposes no address bound; do not treat five literal variants as exhaustive.

Actual descriptor selector 00C4 tested in five modes, yielding five known pointer/length pairs. Explicitly initialize each consumer 40D2/4118/4170/41DD with each byte position of the produced descriptor, execute through real59F7 return, check CODE byte and increment including carry. 1256 cases. No autonomous transition, concurrent overwrite exclusion or full copy loop claimed. The four consumers depend on mutable IRAM39..3B; only known produced ranges checked. Actual6536 loop to6567 reads 56 bytes from CODE58CC into XDATA1040..1077, exact ordered writes (one case). Four other sites 89BC/89EA/8A0B/C246 locally set kind1, actual MOVX reader verified for 256 synthetic base/index pairs each (1024 cases); not CODE reads on those tested entries. W08 and Ghidra should consume result ranges as local evidence, retain blocker for unknown source reachability and actual packed image qualification. No USB host arbitrary CODE read established.

## Reproduction / constraints

Local Python3; restored isolated directory from owner-local Phase16 archive SHA256 1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998 verified, baseline ZIP 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311 and raw SPI 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f verified, both W2 equal. Original Phase10 VM unchanged, hash 814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e.
    python diag6k.py /path/phase16 /path/binaries_only.zip run1.json
    python diag6k.py /path/phase16 /path/binaries_only.zip run2.json
    cmp run1.json run2.json
Two completed runs exit0, byte identical, 7666 cases each. 5376 copy,5 literal,1256 descriptor-consumer,1 generic-loop,1024 XDATA,4 preserved-pointer fixtures. Source SHA256 68d3e123f8045f6eb407b3db80b478e0528222c1130a5188e7b07597ce141dfa blob 4ccc0692077026ec09429f34dd61ebae7b34d489; result SHA256 83ca39cdb047338fa231759df0d8c2fd15e8cedb776cdc36e5c0f83940189208 blob f8c441f4cffbcd3795a097dff1b3469c42f77f75. Exact local and uploaded Git blobs match. Independent ABI15/Ghidra replay NOT RUN; physical properties, global pointer provenance, hardware/live access NOT established. No original bytes, patches, compiled firmware, or other workstream edits. Next trace real pointer producer/consumer through EP0 and scheduler, and prioritize offline management response and Windows GUI foundation. No live whitelist.
