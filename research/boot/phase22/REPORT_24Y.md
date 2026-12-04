# Phase 24Y — ordinary direct-parent and gate classification for restored D4B3 callers

W01 Issue #1 PR #14. Previous technical Phase24W/X commit d01222a12e12aae496c3115c2e3c9f03010f6bcd. This stage uses only the verified original owner-local generated W2 assembly `phase15/out/w2_LOCAL.asm` (SHA256 `b69f7d5901e09d4483012241de5cf7db90a46d39abc2a44a84cda0ac3cc4a4b9`), not original source/binary. No hardware or W1/ROM/indirect event claim.

## Exact direct instruction edges

`w2_direct_parent24.py` enumerates all ordinary exact `LCALL/LJMP` references to the four Phase24W direct D4B3 entries. **19 literal edges in this specific disassembly**, not an exhaustive run-time call graph:

| D4B3 wrapper | ordinary direct LCALL/LJMP callers | count |
|---|---|---:|
| C27D | 6F79,6F91,B0E6,C6D8,D20E(LJMP),D899,DD9A | 7 |
| CC8E | 847E,AC6F,B540,B6DB,B71C,B8D7,C4FE,C808 | 8 |
| D211 | D873,D8A3 | 2 |
| D5ED | D2F7,D3A7 | 2 |

Seven of the eight CC8E callsites have a literal prefix `MOV DPTR,#7098 → MOVX A,@DPTR → JNB ACC.0,skip → LCALL CC8E`. The eighth at `B71C` has the **joint predicate** `7098 bit5 SET` and `632C bit1 CLEAR`; the former is a JNB and latter a JB skip. Both D5ED callsites are prefixed with `R(7E09)` and skip the D5ED call on **nonzero**. These conditions are exact local original instructions, but the upstream producer and physical register meaning are *unproven*. Do not assume `7098` or `632C` are USB/IRQ completion status without corroboration.

The source asserts the opposite AB00 dual-DPTR orientations: C27D `342C → 6300` (12 bytes), CC8E `6300 → 342C` (16 bytes), consistent with Phase24W original execution. This is a static consistency check, not new original dynamic proof.

## Validation

Pinned source SHA checked. 19/19 direct edge positions and gate prefix layouts, 7/7 bit0 qualifier instances, exceptional B71C and two 7E09 gates. Two intentionally wrong oracles `--wrong-guard` (claims all eight CC8E gates bit0) and `--wrong-dptr` (claims same destination orientation) rejected with nonzero exit. Source only, Python3.13.5. Generated report hash SHA256 `37ce4983ba6af5562075379db0220a78b1db438ee0936941d076f78e2ab706ab`.

Reproduce `python3 research/boot/phase22/w2_direct_parent24.py /owner-local/phase16`, and repeat with the two negative flags (expected nonzero). No original bytes are published.

## Limits and consumer integration

The ordinary static lexical call graph is **not** dynamic reachability or proof of a real hardware trigger; no exhaustive indirect/ROM/interrupt caller list. Actual W01 differential source 24W/X and EMU independent virtual IRQ witnesses need source-grounded alignment to event producers, specifically `7098`, `632C`, `7E09`, and `3513`/buffer `6300`. DIAG8AA reports distinct `858E→7CFC` original software writes and hypothetical W1C discrimination; do not identify those writes with W01 D4B3 owner by similarity alone. No firmware, hardware, private binary transfer, F03/F05 or export qualification. Next attempt causal original parent-call entry with explicitly documented predecessor stimuli and mark physical evidence separately.
