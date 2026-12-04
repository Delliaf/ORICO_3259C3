# Phase24AA — DD9A/B8D0 completion gate versus preserved 630E status

W01 existing #1 / PR14; follows source-composition Phase24Z. Bounded original-equivalent semantic C is **not the original instruction engine**. This phase extends the freshness question into the already-reconstructed *real original source-equivalent* DD9A/B8D0 setup/complete contract. Not new original/native/silicon replay. No assumption of concurrent command reachability.

## Pinned source and exact boundaries

- `research/boot/phase22/jm_w2_identify_setup23.c` Git blob `4415c0ea4d334f5ec2c6da91a2e76e8b4abe7d87`, previously differentially qualified against bounded generated-original W2 in Phase23J.3f.
- `jm_setup_submit()` source models original DD9A: writes7018=21, copies 12 taskfile bytes from342C..3437 to6300..630B, writes6310=08 / 6311=00 / 6312=3513 / 6313=27, callback B8D0. It does **not** overwrite mailbox630C..630F.
- `jm_setup_poll()` source models original B8D0: tests `7098.bit0`, when true copies *16* mailbox bytes to342C..343B, copies owner6312 to343C, clears6300..6312, and accepts when `(343A & 0xE1) == 0x40`. Since 343A is copied from mailbox **630E**, this status byte is one of the four bytes not populated by the 12-byte submit.
- Real hardware may change readiness/status as a side effect of 7018, DMA, or ROM. Such behavior is explicitly absent from this test; it cannot show spurious readiness or a real stock defect.

## New composed-source counterexamples and controls

With deliberately seeded 630C..630F `A3 B4 40 C5`, fresh 12-byte taskfile and supplied `7098.bit0=1`, DD9A→B8D0 takes original C's **success callback D883** despite no external response refresh. This is a *conditional source-level stale-status admission witness*, not evidence such a status combination can arise on silicon. It identifies exactly the acceptance dependency: current completion gate must certify that **630E and its companion response bytes belong to this command/generation**.

Under synthetic different status `630E=0x41` and the same readiness bit, callback is CBAD and error3414.bit6 is set. Bit5-only readiness with pending timer does **not** trigger B8D0 completion, unlike the exceptional B71C caller identified in Phase24Y. Readiness absent with timer expired takes CBAD/error3414.bit5; a complete 16-byte freshly supplied response with valid status is accepted. A duplicate artificial B8D0 call after the mailbox clear sees status0/owner0 and takes error, not another success. None of those test sequences proves hardware admission/transport reachability.

The new test `w2_setup_status_freshness24.py` compiles the **unchanged** source with a 64-KiB synthetic XDATA bridge under GCC13.3.0 `-std=c11 -O2 -Wall -Wextra -Werror -fPIC -shared`, Python3.12.3. Six scenarios pass; four independently compiled wrong variants are rejected: wrong readiness bit5, overly broad status mask, wrong owner byte6313, truncated 12-byte completion. Two complete runs byte-identical. Result `w2_setup_status_freshness24.json` SHA256 `8d83324fe6bc94c97b2fd249974f245b3e1a2c8565cac94b2e97c24a2a9bf047`.

Reproduce: `python3 research/boot/phase22/w2_setup_status_freshness24.py > /tmp/phase24aa.json`. Script enforces exact source Git blob identity and does not need owner-local private binaries.

## Remaining essential original-semantics work

To establish **whether** the conditioned stale-status schedule is possible, recover the original event producers of `7098.bit0`, `7098.bit5`, `632C.bit1`, actual semantics of writing `7018=21`, DMA completion's write footprint including `630E`, mapping/generation of `6312`, and callback ownership/scheduler/ROM contract. Find the original IRQ producer, correlate with independent EMU/GHIDRA/DIAG but do not assume equivalence from similar register names. Physical timing/clearing, actual IRQ delivery and next-command exclusivity remain unknown.

For CLASSIC/W08, treat this as a narrowly scoped **missing acceptance contract** for future verified HAL/transport implementation, not a bug fix, release test, native target ABI or experimental device admission. Original source semantics unchanged; existing F03/F05 and formal AUDIT blockers G0–G6/EQ still apply. No firmware changes, flash, media IO, private binary transfer, CI, or hardware operation.
