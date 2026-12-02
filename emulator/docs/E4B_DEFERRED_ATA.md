# E4B-DEFERRED-ATA — original request to deferred ATA and response — 2026-12-02

Issue #15 / PR #16. Parent 01c7e5d41153013a25b06fe4321601e693a99256; tested source d693abd23ad701b6574946a5a586de0a58563b2f. Target project 0565 / 105.1.0.7. Read main AGENTS 8bf6af52db5fbd6db86fe2fd512f356d37aad1de, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66, WORKSTREAMS ab2e756ad8f23440892f12a266def687b9cb636e, README/STATUS/ROADMAP/findings/architecture/workflow. Live W01 PR14 94b111bc560f46e6568cd98b310e0cc2ad62b806 Phase22A.6e handoff and DIAG.6c issue handoff; Ghidra PR21 4388d517e0336a27ecd1a9f8c12b6b7ce9f05b4e W1 flow handoff. Exact independent W01 jm_deferred22.c blob 9888749d0a22fc1b902566b7c05017f8a4a923c1. No newer RAID/DIAG implementation imported.

## Environment
Own isolated /workspace/emulator-deferred-ata in running orico-w07-ghidra ATL, copied previous own source and read-only input. No restart or sibling modification. GCC 14.2.0/Python 3.13.5 from restored environment. Resource pin 02e86fadfa8a4565642de6768beb4f3325f31f56, original SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f verified by parser. No raw image or private outputs committed.

## ABI13, explicit deferred profile
CpuSession(service_deferred=True) requires service_gate and service_dispatch, existing flat/queue/IE/readback/integrity profile. B9 read-only fixture; F5 writes 04/0F, BB write 50 only; prior profiles retain strict behavior, BB write remains forbidden without explicit deferred mode. No physical interrupts, readiness, DMA, context selection or BB device action inferred. F5 reads and other writes trap; snapshot profile identity checked. Native rebuild required.

## Observed W1b0 entry/deferred state
Original 99A2 reads actual packet group/subcommand and assigns IRAM14:15=A340 (02/03) or A51C (03/03), returns after 42/44 instructions. Harness invokes next handler using checked original marker and explicit outer frame; not autonomous main-loop scheduling.
- A340: FD1B nonzero or FD11 zero -> local status04, original 8272. Otherwise C4 nonzero returns preserving A340; C4=0 writes F5=0F and schedules 74DC.
- A51C: B9 zero or F75B zero -> local status04, original 8272. Otherwise C5 nonzero returns preserving A51C; C5=0 writes F5=04 and schedules 6F4B.
- 74DC checks EC84, returns while nonzero, otherwise reaches taskfile copy 74EF. 6F4B checks EB36, returns while nonzero, otherwise original 6F5E writes BB=50 before copy 6F61. BB remains explicit byte fixture, not SATA status semantics.
288 original entry/deferred tests (2 paths x4 first x4 second x3 busy x3 deferred flags), compare actual entry decisions with unchanged W01 C jm_ata_service_gate, subsequent deferred behavior independently asserted. 180 entry error paths execute original complete finalizer with supplied FB stream; 72 entry busy,24 deferred busy,12 copy-ready. All replayed full snapshots. Non-error paths preserve status A5, E799=1 and E787=1. These are isolated synthetic pending states, not proof hardware-ready flag provenance.

## Joined request-to-ATA lifecycle
48 successful chains from synthetic CRC-valid D400 packet: 2 W2 banks x2 paths x2 explicit virtual ports x3 read-like ATA commands (IDENTIFY/SMART READ DATA/READ DMA EXT) x2 initial ring sizes. Original 6DC7 gate publishes E799 with explicit status observations. Explicit harness entry into 99A2 and subsequent checked original callback markers; original deferred prefix reaches actual taskfile copy, no direct initial PC selection of copy. Original taskfile/queue, virtual ATA, separate original W2 ISR, original marker writers and completion discriminator, readback/cleanup, bounded explicit 464-byte copy, full original finalizer and real nested return/outer RET. Other disk sentinel unchanged. Candidate CRC, returned fields, flag inputs, virtual port mapping and scheduling still experimental. Successful local status0, E799/E787 clear, original queue restored to prior state, payload and trailer assertions. Completion portion snapshot replay retained; entry matrix separately replayed, not a whole-chain device snapshot replay. No full USB host transport.

16 additional actual virtual UNC/timeout paths (2 banks x2 paths x2 explicit ports x2 faults) through same original request/deferred chain. Original W2 traps as previous error model; W1 pending snapshot unchanged, original node and E799/E787 retained, status A5, response_generated=false. No hypothetical local error callback in this new path. Other disk sentinel unchanged; no fake success or automatic recovery. Actual error callback routing remains unresolved.

## Verification
```sh
python3 -m emulator.tools.build --test
gcc -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Werror -pedantic emulator/core/cpu.c emulator/tests/test_cpu.c -o emulator/build/test_cpu_san
emulator/build/test_cpu_san
python3 -m emulator.tools.deferred_ata_probe /owner-local/binaries_only.zip --reference /owner-local/jm_deferred22.c --out /owner-local/deferred.json
```
Final build exit0: 108/108 Python (119.402s), 595044 C step/trap checks across17 groups (+1536), standalone ASan/UBSan PASS. Final original matrix PASS, twice byte-identical full report SHA256 f23e42b4d8a1b238205e4cfb36662989158888ed08a90c4ef304369f01aa2ad7. Previous full original matrices, Ghidra/uCsim NOT RUN this checkpoint; synthetic regressions retained. Eight exact tested source blobs checked against Git tree before ref update:
core/cpu.c fc454e39a52196a853cb98d40373ffd833140146; core/cpu.h 54e6e1084eeaca3e736063d982852581e75d5251; core/session.c 2513a2b0967bca4ba367182a3a7363e31ef71ce5; runner.py 7c3566fbfca29dcb0b6e08c1f9beda7dcf4e3ab3; tests/test_cpu.c 5ef02529caaaaab944bddeb75cef0b715b129481; tests/test_deferred.py e3835874203de68bac26bb742057b4573a9f40e1; tools/completion_probe.py 5e511167d12014dfd5a99495c7d93f3f7d7f5c33; tools/deferred_ata_probe.py abd1d2bfcb90dacdae1ede55b5758740cb76b66b.

## Next
Actual callback scheduler and gate continuation E79C/E794/E795/BB; original W2 error recovery, physical F2/F3/FB, SATA/USB transport. Extend real machine-code-driven write/FLUSH/FUA tests only after outbound data/ordering model, no claim of actual disk persistence from read-like cases. Full boot, S01–S18 acceptance and NAS differential remain open. No original firmware or hardware, sibling workstream, CI, resource, root governance, merge or release changes. Rollback by reverting bounded source/docs commit and rebuilding ABI12.
