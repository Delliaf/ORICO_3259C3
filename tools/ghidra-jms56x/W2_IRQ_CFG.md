# W2 IRQ direct CFG closure and Bank1 ownership — 2026-12-03

W07 #20 / PR21, parent cf50962791ce9fdfdd34d95f9c313e7e448655cb. Same main/dependency pins as W2_IRQ_EVENTS.md. Verified both original backups and archive, W2 identities. Local Python/GCC only. No ATL, new workflow, or original data in CI. Re-decode all28953 main and410 orphan instructions with archived decoder; exact listing and target encodings, nonoverlap and extent checked. Enumerate explicit direct CALL/RET, conditional successors and stack-depth states from all four substantive vector entries. Unknown transfers and explicit SP writes fail closed, ordinary RET must match abstract call frame, RETI requires only initial two-byte frame. UART loop revisits deduplicated; no termination claim. No asynchronous IRQ or computed/unknown entries explored.

| vector | direct closure instructions (including shared) | conditional edges (including shared) | helper targets | stack peak incl injected frame |
|---|---:|---:|---:|---:|
|03|87|20|4|11|
|13|124|22|3|11|
|3B|103|22|1|9|
|43|70|20|0|6|

Union379 distinct instructions,82 distinct conditional edges,7 nested helpers. Replay exact prior matrix (same trace hash352b888a...), compare actual executed sets to static sets. Prior matrix covered all379 instructions and76 edges. Three extra ignored-status-bit fixtures (72 executions,72 complete) close remaining six conditional edges. Combined14664 contexts,13328 RETI completions,1336 withheld TI wait stops. Exact set difference empty for instructions, edges and nested helpers. This is full coverage of this classified direct CFG, not all paths, data, real IRQ delivery, hardware register behavior, or global firmware coverage. Stack peaks bound the modeled explicit nonnested IRQ graphs, not arbitrary asynchronous nesting.

## Bank1 ownership constraint

Across all29363 classified boundaries, nine explicit whole-PSW destinations: four literal PSW=08 writes and five POP PSW restores. No explicit RS0/RS1 bit-write sites. Three literal writes are known vector handlers6E67/739B/9774. Initial assertion restricted writes to known IRQ bodies and correctly failed: additional orphan C96A..C98D saves PSW, sets bank1 atC96C, uses CODE nibble table BDD2 and nested UART DCE4, restores atC98B and RET (not RETI). No classified incoming direct edge from outside orphan found by checked inventory (handler external edges checked separately; IRQ closure itself has no such call). No promotion to reachable root or hardware vector. Four known IRQ body ranges have exactly their four external direct vector entries; no AB00/AB1C entry in their complete explicit closure. Thus the previous 72 synthetic Bank1 copy corruption witnesses lack known direct caller-bank provenance and must NOT be treated as real failures. Ordinary foreground Bank0 assumption still conditional on real reset, intact PSW frames, computed/unknown entries and actual interrupt arbitration. No claim Bank1 is globally reserved or arbitrary nested IRQ safe.

Two identical final local runs, exact source SHA256 d446279c191685daf04d3a9056dd8c3427c865d30e772b46752bb1f048362911, aggregate SHA256 117700dd716f759758ebd37e513ee8f66fa33e8dfc3ed6d730876fb57f440e85. Source and aggregate Git blobs verified before updating ref. No raw image, full graph/listing or trace committed. No Ghidra/latest native rerun, hardware or firmware change. Next UART orphan contract and actual TI/event ownership, Ghidra annotations with explicit context, independent cross-tool validation.

    python3 w2_irq_cfg.py PRIVATE_PHASE16.zip PRIVATE_BACKUP.zip
