# DIAG.6l — EP0 original descriptor staging and rejection

2026-12-03; PR14/Issue1; experiment pin 27b69fdcccae8452aa8e2b45e3af82b567c3d885; publication parent 27b69fdcccae8452aa8e2b45e3af82b567c3d885; DIAG paths only. Same reorganized main and reviewed dependency pins as DIAG6k; latest Phase22 handoff 5e0e1872405866f31c88a79bfb593433cd23dad7. Original owner-local input remains verified. No sibling compute or hardware, firmware patch, release, or live transport.

## A — complete local reject branch for retained pointer

DIAG6k found 03E1->03F8 retains the previous IRAM39..3B pointer. New exact original local dispatch at012D: enumerate all256 values of XDATA35C3; 1->0170,2->0223,4->02D6,5->02E2,6->03CB,10->03D6,EE->03E1,0->0164, others->03E9. Stop at local branch entries; not execution of all descriptor bodies.

Execute actual DD90->7E29/7E76 to copy an eight-byte synthetic setup record from 5300 (bit00 set) or1000 (clear) into 35C0..35C7, swapping byte order for paired fields. Original callback60:61 becomes A72D. Execute actual A72D->2B8D->0046->012D->03E1->03F8->59F7->04BA, using type3,indexEE, all256 low request lengths and four preloaded incoming CODE pointers. 2048 sessions, both mode bits. 03E1 sets35B4=FF, actual generic read returns one CODE byte, local length341A:B set to that byte. Then A735 sees FF and branches to A76C, calls DD68 (D553/D567) to set35B6=1, set5027.bit1 or0042.bit7 and retain35B4=FF, DEB4 writes7008=FF; callback60:61=DC19, NOT40B2. Executing installed DC19 returns DF5A with mode-dependent5002.bit0 or0009.bit1 set. Ordered writes exact, incoming pointer unchanged. No staged payload transfer in this tested branch. This resolves the local reject behavior of the stale pointer identified in DIAG6k; it does not prove source pointer reachability, physical USB STALL or host-visible data/status, timing equivalence, or that different scheduler/IRQ state could never expose a different behavior.

## A — valid configuration-descriptor local path

1295 sessions: five known configuration selections from actual00C4, all low request lengths0..255 plus256,257,65535. Actual DD90 intake then A72D sets pointer and clamps length to min(request,descriptor_length), installs40B2. Execute installed 40B2 callbacks, preserving local pointer and length across calls, with explicit ready observations for 9F9E/BD1F/C2D3. No manual replacement of callback destination; actual caller still supplied by test, not autonomous foreground scheduler. Exact ordered staging data bytes checked against original CODE; no wire traffic. 2458 staging turns and2263 ready callbacks, counts nested in sessions.

Bit00 set (SS descriptor selection): writes at5300..533F exactly min(64,remaining). Full 64-byte turns keep40B2; short/zero tail sets BD1F; explicit50E4.bit0=1 observation leads DC19; run DC19 to DF5A. Bit00 clear (HS/FS selection): writes at1040..107F, rounds final nonzero short transfer up to multiple of4 while 004C retains unrounded valid byte count. 9F9E explicit004F.bit7=1 yields40B2; zero length sets C2D3, explicit004B.bit7=1 yields DC19; run DC19 to DF5A. These observations are synthetic, not modeled real EP0 events. No direct physical delivery, handshake, reset/IRQ ordering, or stall semantics proof.

| Source | Advertised bytes | Max actual local staged CODE bytes |
|---|---:|---:|
| 5712 |121|121|
| 7D8F |44|44|
| 578B |85|88|
| 7DBB |32|32|
| 7DDB |32|32|

744 aggregate padding bytes across the tested request combinations; not distinct addresses or leaked wire bytes. In particular 578B..57E2 inclusive must be considered CODE-as-data for these tested USB2 configuration descriptor sessions, rather than only 578B..57DF inclusive. This is a material amendment to DIAG6k bounded descriptor witness ranges; no intersection with four W08.15 proposed helper extents. Do not equate reported transfer length and internal CODE-read footprint. W08 CODE-as-data blocker still open for unknown pointer producers, other descriptors/generic MOVC, physical aliases, concurrency and actual packed image qualification. No arbitrary USB CODE read demonstrated.

## Reproduction

Python3.13.5, owner-local Phase16 archive SHA256 1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998 verified earlier in same restored environment; baseline ZIP 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311 and raw SPI SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f checked, W2 views equal. Original VM SHA256 814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e checked; exploratory first run hit unsupported SUBB direct at410E. Added exact local SUBB direct handler in memory only, original VM unchanged. No synthetic copy helpers or skipped instructions.
    python diag6l.py /path/phase16 /path/binaries_only.zip run1.json
    python diag6l.py /path/phase16 /path/binaries_only.zip run2.json
    cmp run1.json run2.json
3599 cases per run (256 local index routes,2048 reject sessions,1295 config sessions), both exit0, byte identical. Source SHA256 0cab2300adbc9786a272ae2669c03342da725dfec8667593bb4a74b8c78ec025 blob e4beb6bd80a9c6f02f45eb0c82581a900c34873e; result SHA256 4640dcef904e0956653fe6dc5193888cc41803f404841cc3ffcfd6d269e78b32 blob c1c4d83378f7c38c0786d54f75ea44675619bc63. Exact uploaded source/result Git hashes match local. Independent native/Ghidra replay NOT RUN; physical properties and all-path source provenance remain unknown. Next offline program consolidation and remaining standard management reply semantics, coordinate actual event producers with W01/emulator. No live whitelist expansion.
