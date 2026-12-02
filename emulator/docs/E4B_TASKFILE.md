# E4B-TASKFILE — original W1 producer / virtual ATA / original W2 ISR — 2026-12-02

Issue #15 / PR #16. Parent 917e974a935a9f75fccd585964f6d9bc52c4983c; source checkpoint 77fdb6b066fd80f2ba04d55f14768b859ef489db. Target project 0565 / 105.1.0.7. Read main AGENTS 8bf6af52db5fbd6db86fe2fd512f356d37aad1de, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66, WORKSTREAMS ab2e756ad8f23440892f12a266def687b9cb636e. W01 PR14 pin 96fcc834d7d645e220a5b9430d0e36af6baf10a9, HANDOFF, REPORT_22A3_B3 and REPORT_22A4; Ghidra PR21 e805344c7aa843e726b3a23e5c4d9ba9b68bb78d HANDOFF and #1/#15/#20 comments. W01 service packet copy provides exact bounded code paths, not proof of on-wire SATA trigger, port mapping or DMA. A4 integrity gate/finalizer not implemented here.

## Lab / input
Isolated /workspace/orico-e4b-taskfile and /workspace/orico-e4b-taskfile-results in existing running orico-w01-phase21 ATL sandbox; prior emulator directory copied, no sibling worktree changes or sandbox restart. temporal-dev-server remains stopped. Original ZIP from previous verified owner-local lab, resource pin 02e86fadfa8a4565642de6768beb4f3325f31f56; baseline parser verifies SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. GCC 15.2.0, Python 3.13.5. No raw image, proprietary listing, generated disk or private diagnostic committed.

## Native opcode capture and explicit adapter
ABI7: optional taskfile_latch=AA or BA in CpuSession. Direct writes to the selected SFR store byte and emit retired write event; read and RMW remain strict traps; other register and default profiles unchanged. Faulted instructions do not emit a write event or modify CPU. Snapshot identity includes selection. This is a write-only candidate latch, not physical command issuance.
Original W1 bank0 bounded paths:
| Entry CPU | Destination XDATA | Opcode SFR | Write CPU PC | End CPU |
|---|---|---|---|---|
| 6F61 | F762..F76C | BA | 6FED | 6FEF |
| 74EF | FD22..FD2C | AA | 757B | 757D |
Packet bases D200/D400 supplied via IRAM1A:1B. Strict profile executes 130 instructions then traps on selected opcode SFR; opt-in executes 131 instructions and stops at bounded endpoint. Capture checks exact ordered source reads +12..+1C,+1E, ordered 11 destination writes, equality of transferred bytes, exact retired MOV direct,A at known PC and final latched values. No continuation fabricated. Input packet provenance/host integrity remains unknown.
Explicit interleaved candidate layout: bytes 0/1 feature, 2/3 count, 4/5 low/expanded low LBA, 6/7 mid/expanded mid, 8/9 high/expanded high, 10 device. This is a bounded hypothesis motivated by W01 F768/F76A SMART signature and observed copy; not proven general taskfile register layout. Decoder handles constrained LBA28/48 read/write, FUA, IDENTIFY, SMART READ DATA, FLUSH, cache features and single-block DSM. Rejects unknown opcode/unsupported shapes, inconsistent payload length before submit. Caller explicitly selects virtual port independent of F7/FD. Outbound write/TRIM payload supplied by harness, not original DMA. No automatic taskfile submission from general CPU writes, no physical SATA FIS/NCQ register contract.
 
## Executed original-code comparisons
Pinned independent W01 host C reference research/boot/phase22/jm_service22.c blob dee978445ea1f87b6adfb1c04d029e0ad88149ac verified before GCC compilation. 1024 bounded copy comparisons: two routes x two packet bases x all 256 feature low bytes, six opcodes sampled cyclically, other fields deterministic random. Exact 11 bytes and opcode agree; 134144 original instructions. Four strict controls trap as expected. Not the complete W01 6144-case cross-product or full machine-C translation.

## W1 -> ATA -> W2 chains
Separate original W1b0 and W2b0/b1 CPU sessions joined by explicit harness, not physical bank switching or one continuous firmware machine. Original W1 produces taskfile bytes and opcode; decoder builds Request from capture (not from manually supplied opcode), scheduler executes virtual device, explicit experimental event route publishes status and original W2 ISR runs. 2 W2 banks x 2 W1 copy routes x 2 packet bases x 2 explicit port choices x 11 scenarios = 176 cases. Virtual HDD/SSD capacity 2^44 sectors each, sparse in memory. All original W1 captures and complete W2/scheduler state replayed from snapshots. High LBA48 0x1122334455, LBA28 0x03455666. Independent other-disk sentinel verified after each case.
- 128 actual successful virtual ATA results and original RETI (7447 for p0; 6F1E for p1): IDENTIFY/RPM 5400 vs 1, synthetic SMART READ DATA, LBA28 and LBA48 read, WRITE DMA FUA EXT, FLUSH EXT, cache disable, DSM/TRIM. Durable FUA/FLUSH/cache-disable data checked after synthetic power loss/on. TRIM zero policy synthetic.
- 48 expected failure cases retain actual IDNF (bounds), UNC, or no ATA status (timeout), with original active ISR blocked at unknown/denied MMIO. p0 bounds/UNC CPU 73B7 -> XDATA7018 R, timeout DEB9 ->7008 W; p1 bounds/UNC 6E83 ->5006 W, timeout 6E9B ->5004 W. No successful completion fabricated; timeout does not write. Full ISR recovery, hardware ack/routing still unknown.
All 176 cases PASS against these bounded expectations, not full S01–S18 or physical validation. Full private report twice byte-identical SHA256 5b121f150ec25a6959515cfc2e18fe0eb713722096bb2d13b134103f8ca4ad44. No proprietary bytes in report, only synthetic inputs/results, PC/address evidence and payload hashes; compact summary committed.

## Reproduction
```sh
python3 -m emulator.tools.build --test
python3 -m emulator.tools.taskfile_probe /owner-local/binaries_only.zip --reference /owner-local/jm_service22.c --out /owner-local/taskfile.json
python3 -m emulator.tools.event_probe /owner-local/binaries_only.zip --out /owner-local/events.json
python3 -m emulator.tools.spi_probe /owner-local/binaries_only.zip --out /owner-local/spi.json
gcc -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Werror -pedantic emulator/core/cpu.c emulator/tests/test_cpu.c -o emulator/build/test_cpu_san
emulator/build/test_cpu_san
```
Final full build exit0, 91/91 Python (102.011s), 576865 C step/trap checks across 11 groups (2564 new latch checks), C standalone ASan/UBSan PASS. Final repeated 1024 copy comparisons +176 chains PASS, byte-identical report; prior 8 event cases repeat byte-identical, original SPI 6144 cases PASS (same SHA256 21ad9e06ddac313c90c7c748e4291e8f55073d36d141f940ccaadeb975b2f5ac). Ghidra/uCsim and full W01 generated machine-C archive not run this checkpoint; hardware tests not run. Earlier evidence retained.
Eight source blobs verified against actual ATL SHA1 Git blob calculation and committed atomically: core/cpu.c 3a0618a3f8dd1a555071ceeb349f008e2ca8f322; core/cpu.h eb635a68b9e69456efa3c26362146567028f6aef; core/session.c f7e11f450ade3aa84a52725e67781ddcdb608f4e; runner.py 910637fbdd481d25852480e3a5365ad210f428e7; tests/test_cpu.c 52d788b8b33faf50821772d2c27eb3945bba3403; storage/taskfile.py 143061c0628d9afbd8dc5f5d7fd0b4926592da2f; tests/test_taskfile.py 21fab924fd6ccf91be548ac1aee8e0a7d0c8fff0; tools/taskfile_probe.py b9ca6828eebaadf7e8a19b1e4e92a8818fc1f33c.

## Next
Trace continuations 6FEF..73F4 and 757D..76A6, actual command trigger/queue/descriptor ownership, W1 completion path and W2 SCSI ATA pass-through. Keep E8, W1 reset stores, SPI 716D and hardware IRQ mapping open. Actual USB BOT/UASP, firmware-generated DMA, cold boot and full S01–S18 remain open. No original firmware modification, physical disk access, root governance/CI, resource branch, merge or release approval. Revert bounded E4B commits to restore ABI6.
