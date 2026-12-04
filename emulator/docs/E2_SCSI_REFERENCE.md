# E2-SCSI-REFERENCE — bounded command-level data integrity oracle

2026-12-03, EMU / PR16 / Issue15; parent 0d7f48801a328f9d41feb6833afd74c9a0440925; scope comment7388018400. Persistent source-only server, role emulator, Python3.12.3, detached fa91e34 plus exact published deltas. No private input, new CI, shared configuration, or real disk. Live W01/DIAG46e8b21b9895b5c5c67a77c140766b51306d1765 (J3z actual bounded original AEA8/7F5D traces, DIAG7p physical050), CLASSIC241d7a72edce66323466e526e4e5782616f52701 (reload/runtime mismatch), GHIDRAc35c32d6d0b66fdddce3b3ef501e059d85afa6b1 (synthetic classified decompiler), W088efdf5feae57eec82fd4cbaedd70163259e40cd7 (packed finite-code-union report). Read latest handoffs; no implementation imported. DIAG 050 reports WCE and standby current/saved values, not actual ATA cache state or physical mapping. Do not equate reported page flag and virtual drive cache. No MODE SELECT or power-policy simulation in this change.

## Contract
Independent host-command oracle, not original code or a claim of full SPC/SBC compliance. Explicit bijection of two logical LUN indices to two virtual port indices, including swapped mapping controls. Exclusive synchronous idle DMA boundary; caller supplies exact immutable CDB, data phase direction and length and write bytes. A restricted subset only:
- Standard INQUIRY (single-byte allocation subset, no EVPD), fixed synthetic identification, REQUEST SENSE (fixed-format subset), TEST UNIT READY.
- READ CAPACITY(10) with saturated last LBA, READ CAPACITY(16) with 64-bit last LBA, 512-byte logical sectors, no PMI.
- READ/WRITE(10)/(16), exact data phase, zero transfer count no ATA submission, bounded by DMA memory and 65535 blocks, explicit ATA48 address bound. Only write FUA accepted, group/control and other flags rejected.
- Whole-medium synchronous SYNCHRONIZE CACHE(10)/(16); other ranges/IMMED excluded.
Malformed CDB produces bounded CHECK and residual, unsupported opcode separate sense, host phase mismatch raises before mutation. Media operation goes through DmaAdapter/Scheduler with actual abstract NCQ result, outbound captured bytes, inbound actual scatter. Deadline wins tie. UNC read mapped to medium error, IDNF to LBA range, other accepted ATA failures to aborted command. No-link/offline/suspended/admission/timeout remain distinct status=None with reason, not fabricated SCSI GOOD or CHECK. Residual means conservative command-level undelivered length, not USB bytes transferred or CSW residue. Per-LUN last check sense retained until REQUEST SENSE; no Unit Attention, ACA, full standard sense semantics, queueing or transport reset modeled. Queries are synthetic, not device-reported identity or physical ATA cache. Idle ScsiState holds routing, sense and entire in-memory DMA/media state; invalid mapping/type/sense/owner state rejected before mutation; underlying DMA validates and restores. No file-backed multi-disk rollback. Not integrated with native CPU contexts; reference boundary for later transport comparisons.

## Tests
24 write/read/flush matrix cases (2 mappings x2 CDB widths x2 FUA flags x3 block counts), both LUNs each, correct data and durable data after modeled power loss. 8 error/sense isolation cases (2 mappings x2 victim LUNs x2 widths), UNC and IDNF, three timeout controls per case (missing readiness/tie/late), no successful write or changed media on timeout, offline victim and healthy port progress. Query truncation/residual, 64-bit capacity and saturated RC10, zero-count no ATA submission. Malformed CDB controls (unsupported opcode/shape/flags/bounds/model bound), host phase errors preserve state, invalid routing and boolean LUN refused. Two exact SCSI/DMA/sense replay cases with failed read followed by successful write/read and sense consumption; six malformed snapshot variants per mapping, atomic refusal. Two admission failure cases (suspended and serial exhaustion) preserve entire state/buffer. Initial four groups PASS; final six new groups and related six-module storage regression 43/43 PASS in 0.213s. No unchanged full native CPU suite repeated. git diff --check PASS.

    orico-run --heavy emulator python3 -B -m unittest emulator.tests.test_scsi emulator.tests.test_dma_replay emulator.tests.test_dma emulator.tests.test_scheduler emulator.tests.test_ata emulator.tests.test_media emulator.tests.test_file_media

Source blob ead8c11f010d63fe95afcca778a1cbb9c50ce1b9 SHA256 d2e73992cbebf10b894f1e9c6e1da0fad899cde297ba0443af77a385b4b58aaa; test blob babef6c2d42858eec1f4ac21556dcb7fa7e5723e SHA256 35c76723c8f772cc8362bc00160afb6d2fd13ed9d1e2b69f84fa801d2c129f27. Exact server-to-Git blob match. Eleven unchanged dependency/test blobs checked against current parent:
- storage/dma.py 5f203649a6f0a109e5fc1c4499da9f1572b5861b
- storage/scheduler.py 616b2371af2a0841e94e7f2486608391b640c77c
- storage/ata.py b9144d26a56bd74db5fa3022201abf6aff004d75
- storage/media.py 2a4dacd3fe082ab541ff1f0c0c5d0b8a00693687
- storage/file_media.py 34a74e347fc4bc9fbc458e1db952978d178493aa
- tests/test_dma_replay.py 06860afbc2ae36e0b55e68efe9ab0e168eb23453
- tests/test_dma.py 17d28056146ae18cd0b968e3528701414583ff3a
- tests/test_scheduler.py 7a9b59d5b5852ca2f585f68ac597341f6740c19f
- tests/test_ata.py 8b0d3af71a6feac706e3bc7da39416b422e54426
- tests/test_media.py adc5ec218bd942cedf168514471788ccd0817abc
- tests/test_file_media.py c9dc434a5a36df05bb54155a561b23d965708972

No USB BOT/UASP framing, full SCSI, real ingress, original W1/W2 or mode6 reset proof. No firmware or hardware changes. Existing formal blockers and modified export hold unchanged. Next bounded protocol framing separately, and original-dependent native qualification in authorized private environment, with actual event ownership evidence. No new physical inference.
