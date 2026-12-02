# E4B-QUEUE — original W1 service circular list, submission and local cleanup — 2026-12-02

Issue #15 / PR #16. Parent 0411bf74863f1480d16f8d2750a469770437d119; tested source 7f20a630c33bf155d120878d7b6789a00b96ac4b. ORICO 3259C3 project 0565 / 105.1.0.7. Read main AGENTS 8bf6af52db5fbd6db86fe2fd512f356d37aad1de, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66, WORKSTREAMS ab2e756ad8f23440892f12a266def687b9cb636e; live W01 PR14 bc3a891a8524bd00ceba35ab2dc2c815bc871f17 (Phase22A.6a handoff), Ghidra PR21 78d329371f2d4a11c84793b40e9434121595cfa6 (bounded ABI handoff), recent #1/#15/#20 comments including W05 parking requirements. W01 A6b queue semantics remain open at consumed handoff. No new physical or universal ABI claims.

## Input and execution environment
Separate /workspace/orico-e4b-queue and /workspace/orico-e4b-queue-results in existing orico-w07-ghidra ATL sandbox; copied prior own emulator checkpoint and read-only input. No modification of sibling Ghidra workspace, no restart. temporal-dev-server remains stopped. GCC Debian 14.2.0, Python 3.13.5. Original archive from previous verified owner-local lab, resource pin 02e86fadfa8a4565642de6768beb4f3325f31f56; each original probe verifies baseline SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f via existing parser. No raw image, generated listing, private traces or virtual disk image committed.

## Observed original queue operations (W1 bank0)
IRAM 2C:2D is a big-endian cursor in a circular doubly linked list. Node bytes +2/+3 previous, +4/+5 next, big-endian. +0/+1 not modified by tested operations. Physical allocation/initialization and meaning of node entry fields not established.
- CPU 97D7 uses IRAM4C:4D as new node, inserts after cursor, updates the two adjacent links, leaves cursor unchanged, returns at 9818. Observed 67 instructions in representative case.
- CPU 9483 uses IRAM48:49 as target; updates reciprocal neighbors, if cursor==target replaces cursor with target's next, returns at 94CB. Old links in removed node remain, so stale links are not membership evidence. No proven empty-list representation.
- Exact original code executed with explicit synthetic caller frame and mapped node pool. service_queue.ring checks reciprocal links, no external link, cycle includes cursor, disjoint mapped writable nodes. mutate guards duplicate insert, absent remove and last-node removal before CPU mutation. Last-node restriction is a lab guard, not physical behavior; no claim empty list supported. Independent tuple oracle checks order/cursor and allowed write addresses, unrelated bytes unchanged; on unexpected native fault preserve diagnostic state rather than force success.

284 successful original helper calls (76 insert / 208 remove), 260 rejected invalid requests without mutation; 260 replay groups (252 single valid operations +8 mixed sequences of four operations), 20612 original instructions excluding replay. Four-node pool: all permutations of sizes 1..4 and candidate targets, both operations; mixed real service node addresses EA91/EC20 inserted and removed in all combinations of insertion/removal order with one or two preexisting nodes. Checks synthetic fixtures, not a reconstruction of actual multi-command scheduling.

## Explicit service context ABI9
CpuSession(service_queue=True, ie_map=(), profile='flat') opts into read-only 96/9A/9B and ordinary C4/C5 byte latches, snapshot identity checked. Old API and default remain strict. These values are explicitly supplied for continuation and do not implement bank selection, busy timing, auto IRQ, actual physical context or read/write side effects. Write/RMW to read-only context traps. C4/C5 do not imply physical readiness. Native ABI8 must be rebuilt. No global catch-all MMIO.

## Original service submission beyond Taskfile
Both original W1b0 paths now reach their actual RET under mapped candidate scratch and queue state. At the previous checkpoint these stopped at EAAB / SFR96.
| Path | Entry CPU | Post-copy scratch XDATA | Queue node | Initial IRAM marker | Total instructions to RET |
|---|---|---|---|---|---:|
| F7 | 6F61 | EB6F,EB29,F7AC,EAAB,EB56,EB40,EB36 | EA91 | 54:55=89C3 | 250 |
| FD | 74EF | EC26,EC83,FDA5,EC85,EC84 | EC20 | 41:42=ABE1 | 237 |

Actual submission calls A12B/A567, clears/sets observed fields, calls 97D7 with EA cleared, sets EA on return, writes initial marker. Markers are not completion. Synthetic caller, initial cursor and context fixture (96=1,9A=2,9B=3), no physical mapping. Original W1 submission preserves initial host packet status A5, not a fabricated success. No actual device action from SFR opcode write or queue insertion itself.

## Original local cleanup after virtual ATA / original W2
256 bounded cases: both W2 banks, two W1 routes, two packet bases D200/D400, one or two preexisting nodes, both explicit virtual ports, three read-like commands (IDENTIFY/SMART/READ DMA EXT) with mode0/2 or two fault variants UNC/timeout. Original W1 forms Taskfile and inserts node, explicit adapter submits captured virtual command, original W2 executes ISR. Successful actual ATA Result + original RETI permit explicit harness entry into corresponding W1 response prefix on same persistent W1 CPU/bus; not physical token production or automatic window transition. Returned fields are synthetic echo of selected captured request bytes, not actual taskfile readback producer. Readback original code and optional previous bounded descriptor transfer run, then continue original W1 through A9C7/A9F5 -> 9483 -> ACB8 -> common 8272. Stop before common finalizer: no full host reply or packet transmission claim.
| Path | Readback entry | Cleanup entry | Original cleanup steps | Cases mode0/mode2 |
|---|---|---|---:|---|
| F7 | 7431 | 74D5 | 94 | 48/48 |
| FD | 76D4 | 7778 | 95 | 48/48 |

192 successful local cleanups (96 mode0, 96 mode2 with 480-byte bounded payload transfer), original code returns queue to previous state, clears EB36/EC84 and F7AC/FDA5, sets packet+0B=0 at ACB8 and reaches 8272. Initial unrelated queue nodes preserved, EA=1. FD path sets C4=1, actual latch observation not physical busy interpretation. Readback + cleanup replay matches complete snapshot. Separate W2 session uses existing event bridge.
64 expected failures (32 UNC,32 timeout) leave original W1 node and pending marker untouched, original W2 active ISR stops on first unknown/denied access. No success status/cleanup injected, no original error completion claimed. Faults: p0 UNC 73B7->7018 R, timeout DEB9->7008 W; p1 UNC 6E83->5006 W, timeout 6E9B->5004 W. Other virtual disk sentinel unchanged. All W1 submissions replayed; successful local completion replayed. Full matrix rerun matches byte-for-byte, SHA256 3a4e2cf5b8ca34bcc955822e0794057570334a9c98174bc5dcce64684f6baf55. Compact summary only committed.

## Verification
```sh
python3 -m emulator.tools.build --test
python3 -m emulator.tools.queue_probe /owner-local/binaries_only.zip --out /owner-local/queue.json
python3 -m emulator.tools.readback_probe /owner-local/binaries_only.zip --reference /owner-local/jm_deferred22.c --out /owner-local/readback.json
gcc -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Werror -pedantic emulator/core/cpu.c emulator/tests/test_cpu.c -o emulator/build/test_cpu_san
emulator/build/test_cpu_san
```
Final build exit0, 97/97 Python (85.978s), 587106 C step/trap checks across 13 groups (+4609 checks), same standalone C ASan/UBSan PASS. Three new Python groups cover context strictness/identity, C4/C5, ring invalid guards/corruption. Original queue matrix twice PASS; prior readback 960/288 rerun PASS, byte-identical to prior ABI8 report SHA256 f56d97cc7c1934fe35296468c19616f9b5881b770a9add031ed1127c1775c1c0. Ghidra/uCsim/full generated W01 machine C NOT RUN this checkpoint; no hardware tests. Prior tests retained.

Eight tested source blobs verified against Git tree: core/cpu.c 8dc268fc2a5c853750e9e5de985917524183c73a; core/cpu.h a0d03050ea4bd63bd9ab0afe9a46ecea8a2702ca; core/session.c 7db5bb9f793d9f0e357d5283449478180ca293ff; runner.py 483497bfadcae0293d2f2506b2f8487e4e0f38c9; tests/test_cpu.c f02507b746e71a8b1c24e36fd0e65988d3e3e0e4; storage/service_queue.py 398e356632a0bdea33b4a662bc31d1911d7f9c70; tests/test_service_queue.py 714f45cc9f63794398f1c244fdbc44c5904b1fed; tools/queue_probe.py 9f7c88509b0b9a4aeecd39d60de3d1eb2c0b1226.

## Remaining
Actual producer of completion tokens (ADAB/AD99, ADA8/ADA9), queue dispatcher/initialization, deferred callbacks, context selection writes, complete 8272 host finalizer and real error cleanup. W05 requires preserving explicit USB removal/stop parking; do not infer physical flush/park from these tests. Need evidence-bound W2 failure and E8 semantics, original autonomous IRQ/DMA, SATA FIS/USB BOT/UASP, cold boot, full S01–S18 and E6. Rollback by reverting bounded source/docs commit and rebuilding ABI8. No firmware, hardware, archive, CI, root governance, sibling workstream or release change.
