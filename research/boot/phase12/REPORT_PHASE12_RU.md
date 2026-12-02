# W01 phase 12 — fixed-point graph and recovery gate

Дата: 2026-12-02. Target ORICO 3259C3 / project 0565 / 105.1.0.7. Baseline SHA-256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`. Parent PR #14 `51f745779764a78a755269dfb3c7228331e407e2`. All W1 addresses are **decoded block offsets**, not a proven physical CODE mapping. No device I/O, firmware generation, patches, or changes to F01–F08.

## 1. Graph fixed point (A for bytes and reproducible algorithm, B/C for runtime execution)

Start with phase3 graph and phase5/completion bank1 extension. At every iteration, enumerate aligned `MOV direct,#imm` pairs and the paired indirect dispatcher's `MOV DPL,lo; MOV DPH,hi; CLR A; JMP @A+DPTR` pattern. Also enumerate XDATA pair initialization with an explicit linked-list registration (`97D7`/`1F59`). Seed only in-range targets not already decoded; reject overlap, reserved/truncated/out-of-range decode and invalid inline switch. Repeat until no new roots. Preserve previous nodes. This is a conservative *candidate* CFG; SFR context may change between writer and consumer; do not treat each candidate row as an executed edge. No arbitrary linear-sweep roots.

| Block | Before instructions / bytes | After instructions / bytes | Candidate roots added | Full decoded extent excluding inner CRC | Coverage |
|---|---:|---:|---:|---:|---:|
| W1 b0 | 10922 / 21896 | 20783 / 42195 | 59 (9 rounds) | 44540 | 94.734% |
| W1 b1 | 3988 / 8221 | 4014 / 8283 | 4 (2 rounds) | 10236 | 80.920% |
| W2 | 28562 / 53829 | unchanged, not rerun here | — | 57181 | 94.12% (W04 earlier) |

No new conflicting instruction boundaries; no rejected graph roots in this run. 24584/4733 static graph edges, which include fallthrough, return-site, switch and previous candidate edges. 461 aligned pair-provenance rows, not independent dynamic paths. New roots CSV repeats each root's new-byte count for each associated writer/dispatcher; **do not sum repeated counts across rows**. New b0 bytes = 20299, instructions = 9861. New b1 bytes = 62, instructions = 26. 17/7 indirect JMP sites remain in the graph including compiler helpers and list dispatch; recovered finite candidate sets are not proof of exhaustive runtime target sets. Full generated instruction/edge lists owner-local only.

### New primary chains

- b0 writer 9F6B: `75 B3 00 75 B2 16` sets candidate pointer 0016. Wrappers AB27/AB39/AB4B set SFR9B=0/1/2 respectively, read EA5B, dispatch via B3:B2 only when EA5B=0, otherwise RET. Actual byte sequences for dispatcher AB37/AB49/AB5B: `85 B2 82 85 B3 83 E4 73` from the preceding seven bytes. 0016 adds 1846 instructions/3727 bytes. Its aligned writers 0971→0C94, 06F2→5B8D, 07E4→5D44, 094B→79FC and others form the next graph round. New paired writers for IRAM54:55 also appear (A153→89C3 etc.).
- b0 ACD0 initializes XDATA E792=ABF1 (`90 E7 92 74 AB F0 A3 74 F1 F0`). At A87E, E79C==0 causes E79C=1, registers node E792 at A88E and sets IRAM14:15=99A2 (A893/A896). ABF1 gates on EA5B and indirect-jumps via 14:15 at ABFE. That adds a second major chain: 99A2 adds 1820 instructions/3644 bytes; subsequently 4074, 792A, 6F4B, 703A, 74DC, 73F4, 76A6, etc. Exact root provenance: out/new_roots.csv. Runtime registration context and full entry conditions remain unproven.
- b1 B3:B2 writer/dispatcher 2740 extends 2592, 26CD, 27B9, 26AC. Previous 4 roots from phase5/completion retained. Do not copy b0 hardware configuration to b1.

### Negative pointer controls

Five examples of paired XDATA writes previously considered possible pointer-like values now **land inside** a recovered instruction: FFE0→2A16 (instruction starts 2A15), FFE4→9E34 (9E33), FFE8→350A (3509), FC04→33E9 (33E8), EC88→0C0E (0C0D). This rules out them being ordinary entry addresses in the present origin-0 graph without additional relocation/mapping evidence; it does not prove what the registers mean. Other unproven literal pairs in out/unresolved_pointer_literals.csv are not seeded. No assumed cross-window/ROM addresses.

## 2. Inline switches and code/data accounting

All six aligned LCALL 7CE6 sites now decoded. Parse triples BE16 target, key; zero target + BE16 default. All 131 keyed rows + 6 defaults are in out/switch_cases.csv. Every target is a known instruction start. Execute original helper for every input byte at each call's table; all 1536 cases match independent parser, SP restored. Five aligned calls to 7CB5 consume four inline constant bytes each; never decode as instructions.

| call | table [start,end) | keys | default |
|---|---|---:|---|
| 0DB4 | 0DB7–0DF7 | 20 | 0DF7 |
| 0E07 | 0E0A–0E9E | 48 | 1633 |
| 1093 | 1096–10B5 | 9 | 113F |
| 1643 | 1646–16BC | 38 | 17F1 |
| 474E | 4751–4770 | 9 | 482C |
| 89D2 | 89D5–89EE | 7 | 8A39 |

Every byte in each W1 payload accounted for in code candidate or gap partition, no gaps silently padded or forced into CFG. Gap classification uses exact inline table boundaries, explicit string-pool spans with aligned logger calls and printable/control/NUL pattern, 8-byte bit/16-byte hex lookup shapes, zero byte runs, and linear instruction-shaped spans ending RET/RETI. String/lookup pools are probable data, not proof no alternate execution; orphan-shaped ranges are **not established reachable code**. No unused-space claim.

| Gap class | b0 bytes | b1 bytes |
|---|---:|---:|
| Inline switch data | 417 | 0 |
| Inline constants | 20 | 0 |
| Probable diagnostic string pools | 1551 | 1355 |
| Lookup candidates | 24 | 24 |
| Zero bytes | 80 | 60 |
| Orphan code-shaped bytes | 253 | 514 |
| Unclassified | 0 | 0 |
| Total outside CFG | 2345 | 1953 |

`gap_map.csv` contains all half-open ranges. 253/514 orphan bytes include standalone RET, complete-looking helpers and possible unused compiler routines (e.g. b0 8CFB–8D64, 93EC–9438, AA38–AA4E; b1 1A8F–1AF8, 1B5A–1BBA, 1D5B–1DA6, 209E–20DB). Do not declare the remaining bytes fully decompiled, dead or safe to repurpose. Code/data partition is exhaustive *as a classification* only. The previous percentages included data in denominator; not an estimate of correctness or source recovery.

## 3. E7C9 task gate and selected recovery tail

A: b0 A61A reads E7C9. If zero, CLR EA, write E7C9=1, set IRAM4C:4D=E7C2, call list insertion 97D7, SETB EA, assign IRAM5E:5F=4C1E, write F99F=3F. Else returns unchanged. E7C2 initialized to AA8D at A9A5. AA8D reads E7C1→SFR96, E7C0→SFR97 and dispatches via 5E:5F. 4C1E has several status guards and iterates a table indexed through SFR9B/9C; its own continuation can become A9B0. A9B0 checks 56:57==ADA7, then logs and calls 9A62. **Not a proof of physical disk reset cause.**

A: A8EB RMW FCDB |= 80, CLR EA, clears E7C9, loads unlink pair IRAM48:49=E7C2, calls 9483, SETB EA. Direct caller 7214. AD3A reads E7C9; zero calls 9CB1, nonzero returns; 8EC4/8EE2 assign A3:A2=AD3A (context-dependent). Thus AD3A is a software wait gate, not a spin on an assumed HDD rail. Eight direct A61A callers in candidate graph (55A5,56F8,579C,6AFD,77FA,804F,8398,8EF6).

A: 9CB1 invokes 57CE (clear ECAB+SFR96, compute EC8C+6*SFR96), passes resulting pointer to unlink 9483, reenables EA. Clears selected mask bits FCD8 &= ~SFR A6; 5801 computes EBC6+SFR96 and caller clears that byte; 921A LED helper; SFR A1=80; FDFA=C0; AD55 ORs SFR A6 into E788; 587C with A=1F; clears FDF4. Original instructions checked with *only* 9483/921A/587C stubbed, flat XDATA, 4 indices × 256 masks × 8 representative selector values × 2 initial event bytes. Does not verify the helpers' effects, actual hardware mapping, IRQ races, stale-command quiescence or independent port recovery. No suppression of safety checks.

SFR A6 direct byte references: 19 b0, 2 b1. Only aligned direct writes observed: b0 6C74 and b1 147D, both `75 A6 B4`. Other references read the value to form masks. This does not establish one-hot mapping, read/write alias, side effects, or whether hardware changes the value with SFR96/97; direct access survey, not indirect/hardware proof. Preserve semantics and distinguish FCD8's b1 marker use (phase11).

## 4. Validation and limitations

Python 3.13.5. Baseline SHA checked before decoding; both inner CRCs validated by archived decoder. `graph_closure.py` generated deterministic tables and ran 8 test groups, 19278 bounded cases, all passed. Includes 1536 switch inputs, 327 callback dispatch checks (selected target set, gate 0/1/255), 256 E792 registration checks, 256 E7C9 registration checks, 512 E7C9 release/wait checks, 16384 recovery-tail checks, 2 graph partitions and 5 negative pointer controls. Some helpers stubbed. Results not full CPU emulation, no timing/IRQ concurrency, no hardware test. Repeat comparison in out/reproduction_check.txt; original firmware bytes unchanged. No proprietary dump or full generated listings committed. Rollback: discard this analytical commit; no device operations to roll back.

## 5. Completion boundary and unresolved items

The stated fixed-point expansion using observed paired assignments and explicit list registrations is exhausted; all W1 payload bytes partitioned and remaining orphans listed, and the E7C9/AD3A/9CB1 path documented. This completes the bounded phase12 task, **not all reverse engineering**. Further static work can investigate indirect/computed writers beyond these patterns, dynamic register apertures, MFG/host tools, remaining orphan provenance, or hardware-assisted observations. Full Mask ROM, physical flash bank selection, physical W1↔W2 interconnect, GPIO rail polarity/protection, real DMA/NCQ/FUA/durability and port isolation cannot be certified from the supplied image alone. F05–F08 stay open with W04/W05; physical validation W06 requires separate explicit owner authorization and sacrificial rig. No release candidate or compile/link claim. See consolidated/CURRENT_PHASE12.md and existing unified evidence for prior phases. No new F IDs.
