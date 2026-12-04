# Phase24Z — W2 shared mailbox freshness and owner-composition boundary

W01 / existing Issue #1 PR #14. Work from branch commit `deb15f912fc68c4672c4368ccc480fe7bd3a71fd` (includes DIAG.8ac); source under W01-owned `research/boot/phase22/`. This is a new **composed-source counterexample study**, NOT new native original-machine execution or actual concurrency/reachability proof. Existing Phase24W independently authored semantic C was bounded-compared to generated original W2; Phase24Y direct-parent guards were static original assembly evidence. This checkpoint does not increase those claims.

## Exact source pins and method

- `jm_w2_four_callers24.c` Git blob `f375b456140778b8ff50d516220c2baa93851115` (already bounded original-reference validated in Phase24W).
- `w2_direct_parent24.json` (Phase24Y, exact assembly SHA256 `b69f7d5901e09d4483012241de5cf7db90a46d39abc2a44a84cda0ac3cc4a4b9`; this phase only consumes its saved classification).
- New `w2_mailbox_freshness24.py` compiles the **unchanged** W01 semantic C with a deterministic 65536-byte synthetic XDATA host adapter, then executes five explicit artificial orderings. All source/read/write expectations are independently checked in the harness. Source cannot be silently replaced: Git blob assertion. No physical peripheral responses, DMA, IRQ, true 8051 execution, native independent emulator, USB producer, or state machine arbitration.
- Python 3.12.3, GCC 13.3.0, `-std=c11 -O2 -Wall -Wextra -Werror -fPIC -shared`; 2 executions byte-identical.
- Reproduce at this commit: `python3 research/boot/phase22/w2_mailbox_freshness24.py > /tmp/phase24z.json`, compare to checked-in JSON. No private binary/Flash/archive input is required.

## New cross-function conclusions (synthetic schedule only)

1. **12-byte submit versus 16-byte completion.** `jm_c27d_stage` copies source XDATA342C..3437 into mailbox6300..630B. It writes header6310..6313 but **does not initialize 630C..630F**. `jm_cc8e_stage` copies 16 bytes mailbox6300..630F into342C..343B. A fixture with absent peripheral refresh therefore composes the new 12-byte taskfile and four old bytes. This establishes a *freshness contract gap in the bounded C layer*, not proof an actual completed hardware event can omit these bytes.
2. **Shared mailbox owner/generation.** Two synthetic `C27D` submissions from owner1 then owner2 before a completion cause `CC8E` to return owner2 and owner2's request, with the old four-byte tail. There is no per-generation guard in these C routines. A physical ingress serializing each transfer or DMA owner token could make this schedule unreachable; that must be established separately, not assumed.
3. **Resetting a pending request.** Invoking `D211` or `D5ED` between submission and completion clears the staged body and writes owner/header `0F/27`. An ensuing `CC8E` returns the zero body and owner15. This is a *conditional collision* requiring separate admission evidence.
4. **Snapshot/clear boundary.** `CC8E` reads owner6312 into343C **before** clearing mailbox6300..6312. Header byte6313 remains `27` after completion; an additional completion without new data returns zero body/owner0. This source-level behavior is not a statement about repeated real interrupts.
5. **Status gate divergence.** Phase24Y confirms seven CC8E callsites use `7098.bit0`, but B71C uses `7098.bit5 AND NOT 632C.bit1`. Eight synthetic predicate rows expose contradictory admissions (bit5-only, bit0-only, and busy-bit1 cases); register provenance, timing, freshness and actual silicon semantics remain unproven.

## Verification and negative controls

Five scenarios: (a) no-peripheral-refresh suffix, (b) two overwriting submissions, (c) pending stage then D211, (d) pending stage then D5ED, (e) fully seeded 16-byte completion and then duplicate completion. Eight truth-table rows for documented guards. Three deliberately incorrect C variants **rejected**: copying only12 response bytes, clearing owner before snapshot, and clearing only12 mailbox body bytes. The first attempted mutation of the owner snapshot was *not* erroneous because it still read6312 before zeroing6310..12; it was corrected before the successful reported run. Do not count this failed test design as a safety signal.

Result `w2_mailbox_freshness24.json` SHA256 `88a675aac174f290700d362b067423bf66d60ccf7d665118940c0858e081a4cd`. No physical/current-firmware result, no Flash upload, new image, changed patch, CI run, export, or release.

## Dependencies and next evidence requested

For W01/DIAG/EMU/GHIDRA: establish **actual original** per-command producer of `7098.bit0/bit5`, `632C.bit1`, `7E09`; identify what hardware/ROM/DMA writes mailbox630C..630F and how completion freshness, owner6312 and generation are serialized across both physical bays. Independently determine whether C27D/D211/D5ED can overlap a pending command and what bounds/acknowledgements prevent stale response adoption. Do not equate DIAG SFR E8 with W2 status XDATA or emulated virtual IRQ. Source-level counterexamples are acceptance tests for a future qualified transport contract, not evidence that overlap occurs in stock hardware.

For CLASSIC and W08: do not promote RPM, disk identification, transport completion, ABI/stack/placement or firmware image readiness based on this study. Carry the explicit 12/16-copy and owner freshness checks into future integration and independent qualification. All four formal AUDIT blockers and G0–G6/EQ gates remain unchanged.
