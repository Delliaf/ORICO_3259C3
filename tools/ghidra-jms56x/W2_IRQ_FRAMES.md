# W2 interrupt vector frame contracts — 2026-12-03

W07 #20 / PR21, parent 2d2627648fdb6f67d372f2cada1b4fcd216ed4c4. Same main and dependency pins as W2_CPU_OWNERSHIP.md; no dependency advances consumed mid-checkpoint. Exact owner-local Phase16 archive, identical raw copies/header and W2 CODE identities verified. Local Python/GCC strict compilation of pinned archived C lift. No ATL or CI invocation, no private upload.

Actual eight classified vector LJMP entries 0003/000B/0013/001B/0023/002B/003B/0043, four stub paths, four substantive idle paths, five additional selected event/status paths. Explicit synthetic two-byte return frame (not actual delivery); 13 fixtures x4 PSW banks x4 pre-entry SP (6F/7F/AF/F8) x2 IE x2 DPS x2 register seeds =1664 cases. Exact ordered XDATA reads/writes, full modeled SFR poststate, all nonstack IRAM, active return frame checked. RETI lift returns strict -6 after popping frame and restoring PC; test stops there. No IRQ controller nesting/priority/mask delivery, actual upper IRAM capacity, hardware acknowledgement semantics or deeper event subcalls modeled.

| vector | selected handler | software saves | total stack bytes incl injected frame |
|---|---|---:|---:|
|0003|976A|5|7|
|0013|7391|5|7|
|003B|6E5D|5|7|
|0043|8721|4|6|
|000B/001B/0023/002B|RETI stubs|0|2|

Every selected path returns original frame/SP and ACC/B/PSW/DPTR0/IE/DPS state. At seeded DPS1 all576 nonstub cases leave changed DPTR1 (last selected address); four stub paths preserve both pairs. This is a modeled conditional clobber, not proof hardware delivery can occur with DPS1. AB00/AB1C EA guards constrain normal copy-helper exposure but no all-path interrupt arbitration proven. Scratch IRAM assignments and event bits verified; no other nonstack IRAM writes in tested paths. First three nonstub handlers set PSW bank1 within their bodies; fourth retains caller bank. 31744 instruction visits including final RETI boundary,2944 reads,1152 writes,1664 successful expected RETI boundary outcomes (not physical IRQ passes). Max observed stack7 includes injected two bytes; not global maximum. Two exact local runs and syntax check. Source SHA256 3bfb8231bb0c92977c10989cf1a2c5716f9744a9d2a7149e3c71833ac7a827a1; aggregate SHA256 d96e2eec407606965aa7e31f7e7f92b1fce9ec18188309138e5da06817a00f2d. Exact source/result Git blobs verified before updating ref.

    python3 w2_irq_frames.py PRIVATE_PHASE16.zip PRIVATE_BACKUP.zip

Next event branches with nested calls, true arbitration and callback provenance, independent Ghidra/latest native qualification. No hardware, firmware, sibling, merge or release actions.
