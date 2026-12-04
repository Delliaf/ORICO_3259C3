# W1 nested frame qualification on original-derived C lift — 2026-12-03

W07 #20 / PR21, parent 915ac8c494d8daee76ef01a5e3aa118d55477379. Same main and dependency pins as W1_RING_CONTINUOUS.md; no dependency changes within this bounded replay. Exact original owner archives, decoded W1 inner checks, both logical views and all archived Phase13 lossless rows verified. Local Python3.13.5/GCC14.2.0. Compiled exact archived Phase14 sources as in ring checkpoint. No ATL, new workflow, or original/decoded images in Actions.

Reuses w1_nested_frames.py static two-tier analysis and w1_ring_continuous.py owner-local C lift loader. For every 508 isolated-XDATA accepted entry, all four PSW register banks x four deterministic register/IRAM/SFR seeds x two initial IE values =32 contexts, intact synthetic FFFF return frame at A1/A2. Deterministic isolated XDATA map (address/seed function for initial reads and persistent per-case writes); strict-tier writes rejected. No hardware SFR or physical bus inference. For every step verify active return frame bytes for every caller, decoded direct CALL target and return push, RET target and SP, and observed depth/peak <= static bound. The top-level return must restore SP=A0 and empty modeled frame list. No unknown faults counted as completed. This is stack contract qualification, NOT full register ABI or exhaustive path coverage.

| bank | tested contexts | completed | strict completed | nested completed | CODE-range faults |
|---|---:|---:|---:|---:|---:|
|0|14368|14360|8064|704|8|
|1|1888|1888|448|192|0|

Totals16256 cases,16248 complete,8512 strict complete (overlap),896 nested complete across all28 nested entries,135088 retired steps,17440 RET instructions,7512 XDATA reads/14112 writes. All eight failures are explicit original-derived model MOVC out-of-logical-CODE range (-4), not passes; independent effective address checked. Max observed extra stack4 (32 cases), max static call depth2. No actual physical memory map inferred. Initial draft classification check exempted the checksum row; final version verifies the complete decoded archive rows including checksum, checks every observed fault's opcode and address, and reproduces exact original result twice. Source SHA256 b65580ce91637d67cbbbd134e7c0da1d39ca0b983db4e1a4b7b2e3c0c2a672fe, aggregate SHA256 3c23537434058be674ee28e577371e85299d978e3e809a688cd45ce30fe44c5d. Exact tested source/result Git blobs verified before updating ref. No raw image, generated C or full trace published.

    python3 w1_nested_replay.py PRIVATE_PHASE16.zip PRIVATE_BACKUP.zip

Next independent nested register contract qualification, W2 computed JMP inventory and remaining dynamic provenance. Ghidra/latest native core/physical replay not run here. No hardware, firmware, sibling, lifecycle, merge or release actions.
