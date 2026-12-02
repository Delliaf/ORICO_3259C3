# E4A-W2-BAB8 — D0C0 register sequences and independent actual-call return

2026-12-03. Issue #15 / PR #16. Parent 46f0959e5d10329efa74ee113bb912de3888a92c, ABI15 unchanged. Scope emulator/ only. Read current main AGENTS e21b5435332ff8ebbea2f72d0f669f4f80c5aa5b, STATUS bac65523be7528c2dc4c026f36f950be54ea281f, WORKSTREAMS 713a8c28557c41a41ebd261108889306bb4d8425, coordination/current.json 4897c7d56d0b37771a308a94877fb003f2340822, BOARD-20261203 4dcf6cd7cd4fab251d975701991b0a0544618225, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66. Live heads match inventory: W01/DIAG 84ed3d5dc1eb173b3c223112f867d2959d1cd829 (Phase23D and DIAG.2i), W05 afe753527e59cbefafbf0458211ff3a7acc4f2b2 (abort ownership), Ghidra ed7c0b1eacfdb84e2cc23238d9442cf0eaa988b0 (RAID contracts), W08 2864602a4a844fe493950ebdee853c184c2d10ac (memory helpers). Handoffs consulted; no rebase, integration, or sibling changes.

## Coordination and hardware boundary

Owner reports JMS561U package marking on PCBA-05-000-0456, 30MHz crystal and likely 512KiB SPI NOR. These facts do not establish clock divisors, reset values, register semantics, GPIO routing, port identity or rail polarity. No physical measurements or hardware operation. W01 Phase23D establishes actual queue and READ/WRITE descriptor staging, not physical completion; 35B5, 78E2, 70B7, bit7B/7098 and 630C remain dependencies. W05 abort ownership shows 5056.bit1 also set by C11F in a global-state-changing path; do not identify it as a per-port register. W08 CODE-as-data exposure requires reachable MOVC source ranges before qualifying modified images. This experiment neither qualifies replacement bytes nor changes any firmware.

## A. Native exploratory observations before compute loss

In independent checkout of exact parent in own ATL directory, original ZIP rehashed, ABI15 build succeeded. Starting PC0000 with prior W2 observations (0017=0, 5056=0), then explicitly supplying finite candidate byte latches, bank0 original path continued from D0C3/XDATA5023 at 25825 to BAE8/XDATA704A at 25988 retired instructions (+163). Exploratory Bus maps individual observed addresses only, but is NOT the final site/value-scoped profile. No PC assignment, injected frame or data event. Native exploration of bank1 and final new guarded adapter not executed. ATL stopped immediately before attempt with 704A; list showed no running sandboxes, and own sandbox creation rejected: account has no compute credit left. No sibling restart or stop requested. Local container has GCC/Python but GitHub DNS and codeload unavailable; exact native checkout not restored there. No post-change full ABI15 regression or native snapshot replay claim.

Eight independent read/modify/write byte sequences:
| CPU read site | XDATA |
|---|---|
| D0C3 | 5023 |
| D0CE | 5027 |
| BCBE | 502B |
| DC34 | 502F |
| BCCC | 5033 |
| BCD7 | 5037 |
| DC28 | 503B |
| BCE5 | 503F |

Each executes MOVX read, OR 70, write, read, AND 8F, write. Under explicit ordinary byte storage model initial v becomes (v OR 70) AND 8F = v AND 8F. The physical result, pulse semantics and possible hardware changes between reads remain unknown. D0C0 tail-jumps BCBB; actual DC31 and DC25 return to caller; BCED returns to BACE. 9921 clears 5010..5013 and writes six selector/mask triples at 5010/5013/5015. DA7E writes 504C..504F (00/79/00/00). BAB8 writes 5048..504B (20/00/00/00). Native stops before BAE8 read 704A. No generic status interpretation.

## B. Independent local original fragment qualification

Recovered owner archives from Library in isolated local directory. ZIP SHA256 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311, two 524288-byte reads identical, header match, raw SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Phase16 archive SHA256 1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998; unmodified phase10/vm_w1.py SHA256 814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e. No new CPU implementation, no modification of reference VM. Both W2 code views independently executed from actual C0A7 LCALL BAB8, with explicit input bytes and exact ordered PC/address/value oracle intercepting all MOVX accesses. Actual BAEB writes 704A OR 20, BAEC RET reaches C0AA with reference call stack empty. This is bounded fragment execution using the existing Phase16 VM's separate logical call stack, NOT proof of reset context, native SP, physical SFR, or autonomous foreground.

530 cases across both banks: 512 actual local returns (256 rotated input vectors per bank, every byte value at each of eight inputs and 704A), 18 omitted-input traps (nine per bank). Complete local call checks 75 ordered accesses (11 prefix, 64 continuation). Both banks agree. Eight in-memory mutant controls rejected (four per bank: OR mask, AND mask, selector mask increment, 704A OR mask). Initial exploratory negative control used FF seed and could not distinguish OR masks; corrected to zero seed before final results. No packed or written modified image. Two final reports byte-identical; SHA256 9eeaef2957db5a87f75a0224da6d9794d441c5a54f01bd2f7e068412eac20bd5. Matrix SHA256 fd6fb8dd9e5f95520f72c9144089d978919a6e8292db0071c58c384121918876. Exact source SHA256 697433c76ab2c6b5adc0c612cf807ca7705f8705a9bd7b6831b8f73dd691d7fb, Git blob dac2302a6f09260131aed0473e2ac109de95b21a, summary blob c69ceeea74ba2fc2d17528904215a6c1079048bd. Python 3.13.5, py_compile PASS. No generated full traces or proprietary inputs in Git.

## C. Native continuation probe staged, NOT RUN

w2_bab8.py adds standalone exact site/value continuation contract and opt-in native mode using existing W2StartupBus and CpuSession ABI15. Prior default and qualified probes unchanged. Up to 22 new individual addresses; initial eight RMW inputs and 704A must be supplied explicitly, omitted input stops at corresponding read. Native mode asserts continuous reset to D0C3, exact access sequence, actual BAEC return to C0AA and SP73, absent external events, negative stops and terminal snapshot equality. These are proposed assertions pending actual execution, not new measured results. Full ABI15 test/sanitizer and Ghidra/uCsim rerun NOT RUN. No modification of native core, historical startup, BootedService or firmware.

Reproduction from repository root (private archives outside Git):

    python3 -m emulator.tools.w2_bab8 /owner-local/binaries_only.zip --phase16 /owner-local/ORICO_W01_Complete_Research_Phase16_UNIFIED.zip --all-values --out /owner-local/bab8-reference.json

Next, in restored native environment:

    python3 -m emulator.tools.build --test
    python3 -m emulator.tools.w2_bab8 /owner-local/binaries_only.zip --out /owner-local/bab8-native1.json
    python3 -m emulator.tools.w2_bab8 /owner-local/binaries_only.zip --out /owner-local/bab8-native2.json
    cmp /owner-local/bab8-native1.json /owner-local/bab8-native2.json

After native qualification, continue actual C0AA call D9E4 and remaining C09B; no manual jump to 240B. Investigate event producers and physical handover separately. No ordinary USB/ATA transport, concurrency, physical boot or hardware validation, merge/release, CI or sibling changes. Rollback by reverting this optional research probe and note.

## D. 2026-12-03 native qualification after coordinator ATL recovery

Supersedes only the NOT RUN status above. Assigned isolated worktree /workspace/orico-lab/worktrees/emulator at 8bf12e77e56c54e555493c44c829572a8b6bd422, clean. Coordinator #17 comment 7361528603 and PR34 read; access verified, no lifecycle or package changes. Python3.13.5/GCC15.2.0. Already-owner-archived baseline downloaded to private lab directory, exact ZIP/raw/two reads/header verified. build --test PASS 117 Python and 598884 C (18 groups). Two native default-matrix runs exit0, byte-identical SHA256 9ec450328ec3ce44a6b7d5c5101fad63723ec68f0a3b793afd4bbc341267ec65. 26 cases (18 omitted-input traps,8 returns), all snapshot replays equal, both banks agree,64 ordered continuation accesses; actual BAEC RET -> C0AA, SP73,25992 instructions. No injected events. Exhaustive native 256-value matrix, sanitizer and Ghidra/uCsim NOT RUN in this recovery checkpoint. Previous independent Phase16 evidence unchanged. Actual subsequent C0AA LCALL D9E4 reaches D9E9 write7026=80, strict trap at 25995 instructions. No physical completion or transport claim. Next extend C09B with explicit site/value contract; no manual jump to 240B.
