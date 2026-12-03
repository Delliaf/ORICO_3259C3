# Phase 23J.3a — ATA IDENTIFY staging, completion boundaries and RPM evidence

## Provenance and environment
- Parent d2bfea0afaeaaecb3c9e32aae3cd2d0c9d5de459; preserves concurrent DIAG. Baseline 105.1.0.7 SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f, both independently captured Flash passes identical to baseline.
- Owner-local Phase16 archive SHA256 1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998, manifest 444/444. Generated Phase15 machine translation SHA256 449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463. No original binaries, full disassembly or private diagnostic payloads published.
- DIAG 0.2.1 RAM SHA256 17dd96ab08f1c1409d1e254ac2bc0267305de672c08c25b1a4a05e3569bdc56e. Both passes, 7152 captured addresses each, equal. Not atomic, not an instruction trace.
- ATL stopped (ready=false, stage=stopped), #17 comment 7364300192; no lifecycle actions. Isolated owner-local fallback GCC 14.2.0, Python 3.13.5. SDCC, uCsim and native emulator NOT RUN this phase.
- Cross-stream evidence pins: emulator fdb452a5a13a5bee858aa762e7b03b9e79056524; Ghidra 57226abaca4d5c072ca00249768681d853cfad78; W05 664ebef2ca24a7de74037056e9799fbda852f0ac; W08 b67ccfaa26364f582b2fa02dc3de24cbd39ae8b8 (earlier W08.15 handoff inspected); DIAG CPU projection parent above. Ghidra all 43 domains TOP: no global CODE-as-data safety assertion.

## Reconstructed local contracts (W2)
- C452: clear 3600..39FF (1024 bytes), D9F2 stages 637C..637F = 00 36 00 00, DDF8 clears 342C..343D, sets 342C=1 and 342E=EC (ATA IDENTIFY DEVICE). D695/BE41 initialize callback stack with 5CCB, IRAM45=1, schedule A11D.
- A11D EC branch: count 342C ->3464; D1FA stages 638F/E/D/C descending =0,0,2,0; C27D builds descriptor: 7018=21, copy 342C..3437 to 6300..630B, 6310=08, 6311=00, 6312=3513, 6313=27, 7E2D=5, schedule B70E. Numeric 512 candidate length, physical DMA meaning unproven. D4B3/D724 SFR interrupt guard not reconstructed by this host model.
- B70E: test 7098 bit5 and 632C bit1. Ready/not busy copies 6300..630F ->342C..343B and 6312 ->343C, clears 6300..6312, 7018=21, schedules BA82. Otherwise waits with nonzero 7E2D or sets 3414 bit1 /3417 bit0 at timeout and schedules CBAD.
- BA82: decrement 3464; if zero and (343B & E1)!=40, set 3414 bit2 and schedule CBAD; otherwise 6387=1,7E19=64,schedule B907.
- 20A1: mode0E local B1 field path. Nonzero 3FA9+IRAM40 writes 3A05=1; otherwise copies two bytes from 4C00+2*index. High response byte initialized to zero by fixture, not cleared by the local flag branch. This is separate from LUN mapping proof.

## Static continuation, not a continuous replay
4B5D context selection via 3510+349C ->3513 when 349C<3450, increment, schedule C452. B907 polls 6387 bit0 / 7E19, timeout sets 3414 bit3 and recovers through DDE6; clear and remaining count schedules BA82, else D883 and BE70 callback pop to 5CCB when stack nonempty. 5CCB/18CF validates/dispatches before 1992. These continuation edges are static evidence, NOT covered by the 984 comparisons. 5DB6 actual transport, IRQ, DMA, RPM table writer, physical port mapping and parser validity remain open.

## Actual sanitized DIAG observations
- XDATA 37B2..37B3 = 18 15, interpreted at ATA IDENTIFY word217 offset as LE 0x1518=5400 RPM; 3752..3753 (word169) = 01 00; 3FA9=01, 4C00..4C07 all zero.
- 36C8 and 37CC LE64 = 7814037168; 36AD=B4,36AF=61,3EF8=01,3F10=00,3513=00,34F7=01.
- Buffer contents match multiple ATA fields but the capture is not an accepted-parser transaction or simultaneous response; no proof of actual selected runtime branch. B1 value 1 (prior DIAG) is consistent with capability flag overriding RPM in the original mode0E path; zero RPM table is an independent unresolved producer issue. RC16 local zero provisioning flags (J/I) and B2 flag path may disagree; no physical UNMAP correctness claim.

## Validation
Host C compared against verified generated Phase15 machine translation (not independent native execution): 24 preparation,72 descriptor,288 polling,384 accounting,216 B1 = 984 comparisons. 31200 ordered writes,4416 reads,119976 reference steps; two exact results on independently captured identical Flash passes. Both W2 code views checked, all four PSW register-bank selections, DPS0, synthetic explicit MMIO observations. Callback returned by C, not full target IRAM/SFR/interrupt equivalence. No mutant test in this checkpoint. Exact files:
- jm_w2_identify_fetch23.c blob ed3cadc4f5335ef3b6f7f51997895ee02a0350d4
- w2_identify_fetch23_test.py blob e2f5b89b1e9dbd9d1e079434769d86a320f225db
- w2_identify_fetch23_results.txt blob 7912b316b84d62324e5bfc6624a9e2a933bc9ddd

Reproduce: python3 research/boot/phase22/w2_identify_fetch23_test.py /owner-local/phase16 /owner-local/verified_flash.bin /owner-local/private_ram.jsonl

## Next bounded work
B907/D883/BE70 callback continuation and 18CF validity, actual 3600 producer hardware contract, 4C00 writer, and 5DB6/DF45 response continuation. Request safe DIAG event correlation via coordinator, not direct hardware actions. Compile SDCC and run independent native when authorized environment available. No firmware patch, release, merge, or changes outside W01.
