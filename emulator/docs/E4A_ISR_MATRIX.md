# E4A-ISR — original W2 interrupt handler return and status matrix

Issue #15 / PR #16. Parent 0d0d772022089a47361e4661e9a52bb7d92ec17b; source 046c3dddef95160f13d4c476080b3368f83f0de1, isr_matrix.py blob 8620b80a742ae430fe5fd7ac6a9d47963aaa7501. Target project 0565 / 105.1.0.7. Read main AGENTS 8bf6af52db5fbd6db86fe2fd512f356d37aad1de, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66, WORKSTREAMS ab2e756ad8f23440892f12a266def687b9cb636e; W01 PR14 Phase22B.1 9412b0cf589f1db16b0bca48bdbe6a1a0e80ffbf and Ghidra PR21 731cc83679c1f5599fc02b9a19a4375336db3619 handoffs and issue comments. Ghidra original P-code SP correction, W01 W1 context dispatch, not physical IRQ evidence.

## Lab / reproduction
Separate /workspace/orico-e4a-isr in existing orico-w01-phase21 sandbox; copy of previous emulator checkpoint and read-only input. No other worktree or sandbox restart. Baseline parser verified original SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Original archive pin 02e86fadfa8a4565642de6768beb4f3325f31f56. GCC/Python as previous lab. No firmware modifications, physical access, raw bytes or private traces committed.

```sh
python3 -m emulator.tools.build --test
python3 -m emulator.tools.isr_matrix /owner-local/binaries_only.zip --out /owner-local/new-isr-matrix.json
```

## Explicit experimental inputs
Original W2 both banks, flat mapping, injected vector and synthetic IE-source bit as E4A-IE. Initial SP 6F, return PC CF3E, rotating all four PSW banks and varied ACC (i*37 mod 256), B/DPTR derived deterministically. Byte responses explicitly supplied; all unmapped XDATA trap. Status bytes read-only except 7CE0 explicitly modeled as ordinary byte latch, NOT inferred hardware W1C/ack behavior. No implicit success, status generation, routing or hardware timing. Input sample set S={0,1,2,4,8,16,32,64,128,255}. 0003: 000E all 256 x 000F S. 0013: 7000 all 256. 003B: 5004/5005/5006 S cubed. 0043: 7CE0 all 256 x 7CFC S. Not exhaustive of all multi-byte states.

## Executed results (per bank, identical)
| Vector CPU | Cases | Actual RETI returns | RETI PC | Successful instructions across cases |
|---|---:|---:|---|---:|
| 0003 | 2560 | 768 | 97D8 | 61184 |
| 0013 | 256 | 64 | 7447 | 4224 |
| 003B | 1000 | 288 | 6F1E | 30944 |
| 0043 | 2560 | 512 | 87A3 | 42800 |

Total 12752 cases, 3264 returns, 9488 deliberate traps. 278304 successful instructions in initial matrix (excluding replay). Every case repeated from its initial snapshot, matching result and complete final snapshot. Every successful return verifies actual RETI, PC, SP, PSW, ACC, B, DPL/DPH, IE, inactive IRQ and no pending request. Not a claim that all general registers or XDATA remain unchanged. Other paths stop at first unsupported read or denied write, leaving IRQ active. Full matrix SHA256 a31b0928265dadaadbd6d9f5ccaad8bbd78cfc791ea0272d53177bd0d16c04e8; local only (includes sample bus trace). Counts-only summary published in docs/results/E4A_ISR_matrix_summary.json.

## First unsupported operations
CPU PC -> XDATA address; R read, W write. Counts per bank in summary.
- 0003: 97AC -> 000F W; DE98 -> 0009 R; CEA1 -> 000F W; 97BE -> 000E W.
- 0013: 73B7 -> 7018 R; DEB9 -> 7008 W.
- 003B: 6E83 -> 5006 W; 6EE7/6EF9/6F0C -> 5005 W; 6E9B/6EB5/6ECF -> 5004 W.
- 0043: 878A -> 7CFC W; 8739 -> 7CD0 R; 8755 -> 7CD4 R.

Writes to injected read-only bytes are intentionally denied. Need actual mask, polarity, side effects, latch/ack semantics and source routing before modeling them. No inferred port binding. E8 remains unresolved, no new boot claim. No actual device IRQ generation. No full firmware-driven S01-S18 completion.

## Regression
Build --test exit0: 81/81 Python (11.579s) and 574301 C checks. Original matrix exit0. No C/core changes; previous ASan/UBSan and Ghidra/uCsim evidence retained, not rerun here. Next: evidence-bound branch/ack models and actual peripheral event linkage, E8, W1 reset stores, SPI 716D; SATA/USB original command path and full boot remain open. No firmware, CI, root governance, archive, release or merge changes.
