# E4A / E4C checkpoint — 2026-12-02 — original executable code

Issue #15 / PR #16. Parent aed23bee68ba4cd26f41150c96ca98452f43d025; source checkpoint ddc151739db3e26f96c66fa621703037eb46e2af. PR base db5264c15f0b27717d10fb68461862c2f5b2a668. Target project 0565, 105.1.0.7.
Main AGENTS 8bf6af52db5fbd6db86fe2fd512f356d37aad1de, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66, WORKSTREAMS ab2e756ad8f23440892f12a266def687b9cb636e read; W01 PR14 pin 6a340aac9139de81f9c72957af0015ae91e7da89, Phase18–21 handoffs and reports read including #15 comment 7350763617. Ghidra PR21 2d52a8a358b285b3ab11bc1b98b138f23e17a5ec, EXTENDED.md b24bb9801a2a9d056f1acafa3b042ac4966279da and EXTENDED_TESTS.md 82b9618d6b3eab36755604f4e57fa8fb3543de19 unchanged. No actual page source or ROM/bank mapping established.

## Verified input and isolated lab
Owner-uploaded existing archive catalog pin 02e86fadfa8a4565642de6768beb4f3325f31f56, owner_backups/binaries_only.zip blob 1a4efce913ea346d96d29435efbfe340fd262339. ZIP size 232659, SHA256 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311; both 524288-byte reads identical, raw SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Existing E0 parser verified header, both banks, all outer CRCs, two inner checksums. Decoded W1 payload lengths 44540 and 10236, W2 views 65520 bytes each (identical hash), execution limit DF65 exclusive. Only read-only copy in isolated owner-authorized tenant lab; no binary uploaded, copied to Git, or resource branch merge. No hardware operations.

temporal-dev-server was Stopped; start request rejected because one active slot occupied by orico-w01-phase21. Used separate mode-0700 /workspace/orico-e4a and /workspace/orico-e4a-results in running tenant sandbox, no stop/restart or writes in sibling worktree. Restored all 47 emulator paths against pinned Git tree blobs. Python 3.13.5, GCC 15.2.0. Ghidra/SDCC/uCsim not on PATH or previous toolchain location in active sandbox; not installed/restarted here. Prior independent Ghidra and uCsim tests remain historical. Full original machine C generated archive not obtained; the actual W01 Phase18 independent C transfer projection is available and was executed below. Not equivalent to full generated machine-C regression.

## E4A original reset-entry probes
All runs execute original immutable code, not a reconstruction, at PC 0000 with flat logical bank/window context and synthetic reset state. No confirmed physical reset mapping.
| Bank/window | Policy | Successful instructions | Fault CPU PC | Operation |
|---|---|---:|---|---|
| 0/W1 | strict | 3 | A1BD | write XDATA F0F4 |
| 1/W1 | strict | 3 | 22B7 | write XDATA FC3D |
| 0/W2 | strict | 517 | CF4C | write XDATA 3000 |
| 1/W2 | strict | 517 | CF4C | write XDATA 3000 |
| 0/W1 | first latch candidate | 5 | A1C0 | write XDATA F1F4 |
| 1/W1 | first latch candidate | 6 | 22BD | write XDATA F0F4 |
| 0/W2 | clear range candidate | 25081 | A964 | write SFR A8 |
| 1/W2 | clear range candidate | 25081 | A964 | write SFR A8 |

W1 first latch permits exactly one previously observed address as write-only byte storage, no inferred effect. W2 CF44..CF50 initialization loop observed 8176 zero writes to XDATA 3000..4FEF before subsequent A964 fault; model explicitly maps only that range as candidate scratch. End A=0, PSW=0, SP=71 hex, DPTR=4FF0. Not proof of physical RAM, IE register semantics or power-on context. W1 and W2 are not chained artificially. All eight diagnostic reports repeat byte-for-byte; full private trace SHA256 614db9c9a925a167df5e7fe91fbe3a8a7653b8fc1cecb187f4856a83e6b32785. Public sanitized summary SHA256 0489cf3cc5bedeb2e3510b9653a3bef2039b653d760314f096aa7e1b00c62644. Full PC/opcode trace, bus events and terminal IRAM/SFR retained locally; no proprietary listing committed.

W01 Phase18 exact original W2 helper CPU 59F7..5A31, both banks, excerpt SHA256 9b30c8d981241f799c513d0529a29ec380482d634bee87090c265125a9407ee0. Reused unmodified extract_helper.py, verify_pointer_native.py, jm_pointer.c/h from PR14 pinned above; checked Git blob hashes. 2048 direct independent C projection comparisons PASS; 16 explicit page hypothesis cases, 8 expected strict traps at 5A07/5A30; 2064 retained R3 cases, 11364 successful instructions. Upstream result's emulator_pin is hardcoded historical metadata, actual source parent in this run aed23bee... (ABI5). No full generated machine-C archive or physical evidence.

## E4C experimental SPI PIO
Bounded model from Phase21 original W2 A22A..A281, D954 start, DEDE poll: FIFO 7140, index queue 7141, start/poll 714C, response 7150..7153, local scratch 3478..347D. Four FIFO bytes, index order 0..3, start=1. Returns busy for explicitly configured number of polling reads, then ready and four injected response bytes. No SPI opcode/flash mutation, physical timing, DMA, or actual watchdog. Unknown shapes/readback before completion fail closed; 716D remains unmapped. Snapshot captures FIFO, packet, indices and poll state. Stateful peripheral generic reset explicitly rejected until reset policy known. No broad register latches, no implicit hardware success.

Original A22A entered with synthetic ACC and caller stack return sentinel E000 (outside mapped W2, not ROM). Both full W2 code views independently tested: 256 inputs × 4 poll counts (0,1,3,7) × 3 response patterns, 3072 cases per bank, 6144 total, 597504 successful instructions. Exact ordered writes, poll results, scratch readback, return at A281, restored SP, D954/DEDE coverage checked. Permanent busy per bank: 250-step diagnostic budget, 61 busy polls, PC DEE2; no result writes/return, no physical timeout. D843 direct entry both banks executes one instruction then traps at D846 on write 716D (value 0). Repeat SPI summary byte-identical SHA256 21ad9e06ddac313c90c7c748e4291e8f55073d36d141f940ccaadeb975b2f5ac. Phase21 3072 synthetic traces independently reproduced against native CPU with both banks; agreement is software evidence, not proof of silicon register semantics.

## Reproduction (local only)
```sh
python3 -m emulator.tools.build --test
python3 -m emulator.tools.boot_probe /owner-local/binaries_only.zip --out /owner-local/new-boot-report
python3 -m emulator.tools.spi_probe /owner-local/binaries_only.zip --out /owner-local/new-spi-summary.json
```
For W01 comparison, stage four Phase18 source files from pinned PR14 into a separate directory; run extract_helper.py with original ZIP and a new private excerpt path, then PYTHONPATH=<emulator-root> python3 verify_pointer_native.py <excerpt> <new-summary.json>. The test uses compiled host C projection, not full generated C. Do not copy excerpt or full trace into Git. Boot report refuses output within source tree.

Full build before final probe refinements: 76/76 Python groups (29.623s), 567644 C step/trap checks across 9 groups PASS. Final five targeted Python groups rerun PASS after adding first-latch cases, private output guard and D843 probe. Final original boot and SPI probes each repeated, identical outputs. C unchanged. Ghidra/uCsim, physical tests and firmware-driven S01–S18 completion NOT RUN in this checkpoint.

Verified tested blobs: tools/boot_probe.py 2b662cabd0d76c75ae2318a3fcbc605724916577; hardware/spi_pio.py 075a000bef4d992872a16d8eaf864e7dd8ba1a15; hardware/reset.py b6463a1ec551b5a419a5e7b7124b971f3ae7bc5b; tools/spi_probe.py d6e8344038c68d45182f2318d26f1290e88e8fde; tests/test_spi_pio.py 8a9d1310183f5d36a8ef7dc8553de2aa38f4b2dd. Sanitized outputs in results/; no raw firmware or traces.

## Next bounded checkpoint
Resolve SFR A8 and following W2 initialization with evidence-bound IRQ enable/pending model, W1 F0F4/F1F4/FC3D writes, physical bank/reset/ROM contexts, 716D and actual SPI timing/timeout/watchdog. Continue E4B framing and MMIO integration against original instructions, do not claim USB or SATA access by original code yet. E5 all 18 end-to-end scenarios and E6 original/modified/full machine-C differential remain open. No firmware changes, hardware I/O, root coordination, CI or merge/release approval. Rollback by reverting bounded source/docs commit.
