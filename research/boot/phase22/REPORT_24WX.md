# Phase 24W/X — all remaining direct D4B3 callsites and reversed descriptor-copy roundtrip

W01 Issue #1 PR #14. Previous W01 checkpoint `5482b3596e422eb8a8d724661c5faacd80a18b64` (Phase24V). Owner-local originals retained; both owner-local Flash backups 524288 B have SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`, generated original W2 C reference `449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463`. Both inputs verified before test. No raw image/lift transferred to development server or GitHub.

## Phase 24W: four remaining original W2 ordinary direct LCALL D4B3

Original entrypoints `C27D`, `CC8E`, `D211`, `D5ED`. From each entry run the **actual original generated W2 lift on one CPU** through `D4B3`, optional `DC55`, dedicated stage (including actual `AB00`, `AAEC`, `DED0`, `D3CD` as called), `D724` tail and caller sentinel. Compare against new independently authored semantic C `jm_w2_four_callers24.c` with existing unchanged `jm_w2_d4b3_gate24.c` and `jm_w2_irq_completion24.c`. Strict ordered XDATA reads/writes (addresses and values), complete fixture memory, IE/E8, IRAM21 latch, saved E8 and PC/SP sentinel; missing memory observations fail. Both code views, four register banks, IE `00/01/80/81`, fresh versus pre-latched, three synthetic saved snapshots, two descriptor seeds, two E8 values.

**Corrected material find: AB00 is a direction-sensitive *dual-DPTR* copy**. C27D initializes destination `6300` and source `342C`; CC8E swaps the DPTR register pair and **copies 16 bytes `6300..630F → 342C..343B`**, not `342C→6300`. Initial C semantic model incorrectly assumed the latter; reference trace rejected it immediately (first original `R(6300)`, incorrect model `R(342C)`). Model corrected before passing validation. Other stage contracts:

| Direct D4B3 site | Ordered XDATA semantics before D724 | Header side effects |
|---|---|---|
| `C27D` | `W(7018,21)`; AB00 12B `342C..3437 → 6300..630B`; `R(3513)` | `6310..13 = 08 00 [3513] 27` |
| `CC8E` | AB00 16B **`6300..630F → 342C..343B`**; `R(6312)→W(343C)`; D3CD zeros `6300..630F` and `6310..6312`; `W(7018,21)` | `6312` captured to `343C` *before* zeroing |
| `D211` | D3CD zeroes 16+3 bytes; `W(7018,21)` | `6311..13 = 04 0F 27` |
| `D5ED` | Same D3CD zero and 7018 arm | `6311` remains zero; `6312..13 = 0F 27` |

`D3CD` zeros via actual original `AAEC`, then calls `DED0`. `CC8E` specifically reads `6312` prior to D3CD. The value 0F is a header literal, not a physical LUN admission claim. These stages alone are **not a DMA acknowledge or transfer completion**.

**Validation:** 3072/3072 same-CPU full original-reference comparisons, 768 each entrypoint; 1536 fresh IE/E8 restores and 1536 pre-latched synthetic fixtures; 442368 original translated steps, 23040 reads/76032 writes per backup. Two raw backup runs byte-identical result JSON SHA256 `2481b672167d49c2431d062c2b0f7c0bfcd36064c84b1e77cd8609376369dbdf`. Deliberately wrong dynamic C27D header owner and wrong CC8E 343C readback byte both rejected with exit1 (test script flags). Initial reversed CC8E AB00 direction failed before correction, not counted as pass. GCC14.2.0/Python3.13.5. Original native independent engine not used.

**Target source-only:** Exact semantic C `f375b456140778b8ff50d516220c2baa93851115` copied only to assigned W01 server scratch, Git blob identity verified; actual SDCC4.5.0 #15242 using pinned mcs51 include paths, -mmcs51 --model-small/large --std-c11 --opt-code-size --nostdinc -c. Both pass: small textual REL4650 bytes SHA256 `e16abead5bd29e2701682ccf313268e6a30da60d657da827bcf6f013fa915e63`, large REL4783 bytes SHA256 `20f44edc21f9756c3744c800ac4127b0e0021c6ee1725f2e3d80466ee488adc6`. These are **textual relocatable object sizes**, not deployed CODE bytes; no joint target link in this phase.

## Phase 24X: original two-command memory roundtrip

Second test reuses the **same original CPU, IRAM, IE, E8 and all XDATA** across two actual calls, only setting second PC and synthetic return sentinel (explicit event injection, not natural scheduler). Each call naturally clears D4B3 latch with D724, and next call re-arms D4B3 then DC55; no manual latch reseed. Both ordered permutations tested: `C27D→CC8E` and `CC8E→C27D`. For C27D→CC8E, the staged 12 data bytes copy back unchanged from 6300 into 342C, 630C..630F may fill the other four, 6312 header owner is echoed to 343C, then 6300..6312 is zeroed. For CC8E→C27D, original initial 6300 is first copied to 342C, zeroed, and first 12 bytes staged back by C27D; header 6312 becomes 3513. This establishes *causal model memory dependence under explicit sequential entry*, not actual hardware sequencing.

384/384 connected sessions (192 each permutation), 768 original calls, 145536 translated original steps, 11520 reads/20736 writes; full address/value traces and selected memory and IE/E8 state match semantic C. Two raw backup result JSON exact SHA256 `7253c82bf58cb140b69c158fa249b52794cfe5c76bc44a38fd4b1c4dab86190f`. No physical queue/IRQ event producer, DMA acknowledgement, USB completion, native-original replay, actual memory map, or independent firmware qualification.

## Reproduce

```sh
python3 research/boot/phase22/w2_four_callers24_test.py /owner-local/phase16 /owner-local/verified_flash.bin
python3 research/boot/phase22/w2_four_callers24_test.py /owner-local/phase16 /owner-local/verified_flash.bin --wrong-owner   # expected nonzero
python3 research/boot/phase22/w2_four_callers24_test.py /owner-local/phase16 /owner-local/verified_flash.bin --wrong-order   # expected nonzero
python3 research/boot/phase22/w2_four_callers_roundtrip24_test.py /owner-local/phase16 /owner-local/verified_flash.bin
```

Local original Flash and generated original lift are intentionally not in the repository. External dependencies previous W01 Phase24P/Q exact C sources; run target compile only in approved role scratch. All seven **ordinary direct lexical** D4B3 callsite pairs now have bounded original-reference witnesses (the first three in 24T/V, these four in 24W); this does not prove indirect/ROM/IRQ caller completeness or natural hardware ownership. Need exact dynamic parent-caller provenance and separate comparison against independent native-original engine. Formal F03/F05 and export holds remain. No physical operations or firmware modifications.
