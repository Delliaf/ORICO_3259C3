# E4A-IE / IRQ — 2026-12-02 — original W2 interrupt entry

Issue #15 / PR #16. Parent 1a0fad859299aa00cd626e893e3bfd93f321746b; source 34dfe2c038cc7de4c4b4b3cd18cd69b93aad18c5; PR base db5264c15f0b27717d10fb68461862c2f5b2a668. Target 0565 / 105.1.0.7. Read main AGENTS 8bf6af52db5fbd6db86fe2fd512f356d37aad1de, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66, WORKSTREAMS ab2e756ad8f23440892f12a266def687b9cb636e. W01 PR14 5ff3da0c75cb2aea5274725a9dd0a61d15c9e137 Phase22A.1 HANDOFF and REPORT_22A1, recent #1/#15/#20 comments; Ghidra PR21 4289b9ba326ad340f33a8f5140803e073e9c4847 HANDOFF/README. New W1 signature/stream candidates B3:B2, F2/F3/8F remain unresolved and do not establish A8. Phase19 vector/prologue anchors reused. No physical IRQ mapping evidence found.

## Input and lab
temporal-dev-server stopped, one slot in use. Prior temporary emulator directory absent. Restored 55 emulator Git blobs at parent into separate mode-0700 /workspace/orico-e4a-irq in running tenant sandbox orico-w01-phase21. No use of W01 private input/worktree, no restart. Existing owner-uploaded backup from archive pin 02e86fadfa8a4565642de6768beb4f3325f31f56, blob 1a4efce913ea346d96d29435efbfe340fd262339, archive SHA256 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311. E0 parser verified original SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f, matching reads/header and CRC/inner checks. No binary committed or published, no archive branch merge. GCC 15.2.0, Python 3.13.5. Private diagnostic results /workspace/orico-e4a-irq-results.

## Explicit IE model
Native ABI6: opt-in A8 byte/bit latch, successful A8 read/write/RMW indication and post-instruction value; strict default preserved. Legacy mapped API unchanged in default behavior. CpuSession(..., ie_map=None) is strict; ie_map=() enables candidate A8 latch without sources; ie_map=(('source',bit),...) requires explicit unique binding of every configured IRQ source to bit 0..6. Master bit7 and configured bits form eligibility at instruction boundary. Linked IE replaces Interrupts.enabled, while explicit external masks and configured static priorities apply. Pending requests retained while disabled. Snapshot identity includes bindings; reset uses existing synthetic policy. RETI remains context-aware; no implicit IRQ injection or register defaults outside A8. A8 access flags describe architectural byte reads/RMW/writes, not bus cycles. No exact hardware polling delay, IE/IP reserved-bit semantics, automatic flag clear, post-IE/RETI inhibition, level trigger or discovered JMS56x IRQ-source mapping. E8 remains unknown. Evidence A for executed tests, B/C for standard 8051-like interpretation and target hardware correspondence.

## Original boot
All previous strict and candidate runs preserved; two new w2-ie-candidate cases, ten total. Full W2 logical offset-zero, flat CPU, synthetic cold state, only XDATA 3000..4FEF candidate scratch and A8 latch allowed, no IRQ injected. Both banks after 25081 successful instructions reach CPU A964 (MOV direct,A opcode F5, SFR A8) and write zero; CPU A966 CLR bit AF (EA candidate) executes, A8 remains zero. After 25083 successful instructions trap at CPU A968 (MOV direct,#imm opcode 75, SFR E8 write). No guessed behavior for E8 or physical interrupt mapping. 8176 zero writes to XDATA 3000..4FEF. A8 access log includes both operations despite unchanged value. Full private trace repeat byte-identical SHA256 fdd196197e1b2fbf67548e6956127936101a4375b0f305080ff20abcd089a790; sanitized summary SHA256 f4575e8f1f56c28b0a77a51cf7821f74337dc922770854d406a75b202481a4c3.

## Original IRQ entry
Four W2 vectors tested in both banks (flash offset +10000/+30000), each four PSW register banks x four ACC values (00,35,80,FF) = 128 cases. Synthetic explicitly injected request, chosen IE bit per fixture (0,2,3,4; not a discovered mapping), initial SP=6F and mapped interrupted PC CF3E. Compare stack byte order and saved PC/ACC/B(if applicable)/DPH/DPL/PSW, prologue PC, active IRQ and bank selection, replay through first unmapped read. No automatic peripheral IRQ, no complete ISR or return claim.

| Vector CPU | Handler CPU | Prologue end | First fault CPU | XDATA read | SP after prologue |
|---|---|---|---|---|---|
| 0003 | 976A | 9777 | 977A | 000E | 76 |
| 0013 | 7391 | 739E | 73A1 | 7000 | 76 |
| 003B | 6E5D | 6E6A | 6E6D | 5004 | 76 |
| 0043 | 8721 | 8729 | 872C | 7CE0 | 75 |

First three save five SFR bytes and set PSW bank1; fourth saves four SFR bytes and retains register bank. All save two PC bytes from synthetic entry. All stop at first unsupported MOVX read, no fake reply or RETI. Repeat summary byte-identical SHA256 d35061f8f3c665c2ff55f8824bb77eebfc1c1ba33bc478aa6088e7115d33b030. Phase19 static observations independently confirmed by original native execution. No physical IRQ-source, timing or port mapping evidence.

## Regression
```sh
python3 -m emulator.tools.build --test
python3 -m emulator.tools.boot_probe /owner-local/binaries_only.zip --out /owner-local/new-boot-report
python3 -m emulator.tools.irq_probe /owner-local/binaries_only.zip --out /owner-local/new-irq-summary.json
python3 -m emulator.tools.spi_probe /owner-local/binaries_only.zip --out /owner-local/new-spi-summary.json
gcc -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Werror -pedantic emulator/core/cpu.c emulator/tests/test_cpu.c -o emulator/build/test_cpu_san
emulator/build/test_cpu_san
```
Final full build exit0 81/81 Python (89.697s), 574301 C checks across 10 groups, includes 6657 new IE checks (all byte values and all 8 bits for SETB/CLR/MOV C,bit; legacy strict trap, E8 unknown). Same 574301 C checks ASan/UBSan PASS (not Python/session sanitizer). Original boot and IRQ probes repeated byte-identical. Original SPI regression 6144/6144 cases, 597504 successful instructions, same summary SHA256 21ad9e06ddac313c90c7c748e4291e8f55073d36d141f940ccaadeb975b2f5ac. No independent Ghidra/uCsim rerun this checkpoint; prior evidence retained, full generated machine C unavailable. No hardware tests or complete S01-S18.

All tested source blobs match atomic commit: core/cpu.c a25aa914142c4da71fb78d648089355cdfa74a55; core/cpu.h 87929a58e9bbd87c2827284aa2f7998097512e91; core/session.c f2f21d2d81357a251c54c2d1f6cd8004b6430c37; hardware/irq.py 933ee82416b677d608897f1e1a3237ce1134a3ca; runner.py b7b84ebbcac70b48d2ae727ea5dd27ba2b431d70; tools/boot_probe.py 690622f891591f431b6cdc6923474a993e41ac7b; tools/irq_probe.py a2b003d2d29d2fad2d35a267afb622a5566c537e; tests/test_ie.py 8e0c478a5002d9c96d7c28b1b35aa8aa597ba899; tests/test_cpu.c 262851831b2501714f282479c4658c04bafdcd8f. Public outputs sanitized; full original bytes/trace outside Git.

## Next bounded checkpoint
Ask W01/Ghidra for E8 provenance and four ISR first XDATA reads (000E/7000/5004/7CE0), actual IRQ source mapping and priority, W1 F0F4/F1F4/FC3D, SPI 716D, real reset/ROM/bank context. Advance original execution only under bounded, evidenced policies. Do not equate injecting a vector with establishing real device interrupts. E4B transport/physical peripheral linkage remains open; E5/E6 incomplete. No root coordination/CI/hardware/firmware changes or merge/release approval. Revert bounded source/docs commit to restore ABI5.
