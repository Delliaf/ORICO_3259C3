# Phase 23J.3f — setup taskfiles and distinct non-data completion

W01 #1 / PR14; tested dependency be1911a5b38cbee2285ccfd412b58954469e9133. AGENTS e21b543, WORKSTREAMS713a8c2, current4897c7d; reviewed latest DIAG direct flow/ROM edges, emulator 65d4c3c63072383c7d66ffcc1d64705f88cf4eae second block, Ghidra f30f95f939a06bfb5ed64e68b4fd978b68d47976 W1 shared tails, W05 ae5968a06c62de2a05818ea70acd94c19f5a4bb9 (DIAG constraints handoff), W08 b216c487bacf16ff210628dc8c9d330964755ab9. Same owner-local Phase16 archive hash1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998, manifest verified, both raw flash passes SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f, generated W2 lift SHA256 449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463. No private inputs published.

## Original local contracts (W2 both banks)
DDF8 clears18 bytes342C..343D via AAEC. Five entries then stage taskfile and schedule DD9A:
- CE0F commandEF feature07, timer7E2D=30, IRAM34=2.
- D0A7 commandE1, timer30, IRAM34=2.
- D042 commandEF feature02, timer5.
- C922 commandB0 featureD8, cylinder bytes3431=4F/3432=C2, timer5.
- C8FE commandEF feature03, count342C=345E OR40, timer5.
ATA-standard names suggest SET FEATURES, IDLE IMMEDIATE, SMART ENABLE OPERATIONS; these are command-byte interpretations, not confirmed physical issue or effects.
DD9A calls C27D: write7018=21, copy342C..3437 to6300..630B, set6310=08/6311=00/6312=3513/6313=27, callback B8D0. Original interrupt guard D4B3/D724 surrounds descriptor operations; C adapter only logical XDATA.
B8D0 differs from data-command B70E/BA82: checks 7098.bit0 (not bit5), if clear reads7E2D and waits or sets3414.bit5 -> CBAD. If set, CC8E copies6300..630F ->342C..343B, 6312 ->343C, clears6300..6312, writes7018=21. Tests (343A & E1)==40 (not343B): D883 on match, otherwise3414.bit6 and CBAD. Do not conflate status bytes or assume physical port association.
No RPM field producer proven. No new firmware image, device operation or physical hardware claim.

## Validation
GCC14.2.0/Python3.13.5, 5520 host comparisons: 720 taskfile setup,192 submit,4608 poll, both W2 banks/all four PSW register-bank selections, IE0/81, varied taskfile/state/context/status/timers. 53904 ordered reads,106800 ordered writes,686736 executed reference steps. Two identical JSON outputs; negative control changing status343A->343B rejected by ordered event comparison. Compared callback, IRAM34, SP, IE and XDATA order/state; not complete CPU scratch, IRQ/timing or linked target ABI. Reference generated Phase15, not independent native/Ghidra replay.
ATL Running, own W01 worktree at8143e99 with19 dirty CSV paths; left unchanged. Isolated temporary directory; SDCC4.5.0 #15242 -mmcs51 --model-small --std-c11 --opt-code-size -c exact blob4415c0ea4d334f5ec2c6da91a2e76e8b4abe7d87 PASS (REL6754 textual bytes). Target link/native execution NOT RUN.
Reproduce: python3 research/boot/phase22/w2_identify_setup23_test.py /owner-local/phase16 /owner-local/verified_flash.bin
Exact source/test/result blobs 4415c0ea4d334f5ec2c6da91a2e76e8b4abe7d87, a03cb0afa9276105f25e9ddc263194082c10ef06, 316304ba10c98aa7cf52ed60dcb0ed01e5edc21b.
Next: same CPU chain through three setup commands, D883 callback pops and second IDENTIFY; distinguish failure in each setup; search RPM dynamic writers and host response.
