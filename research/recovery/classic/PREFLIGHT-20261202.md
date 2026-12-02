# W05 preflight — Classic EXP02 / R1 / R2 (2026-12-02)

Research-only verification, NOT authorization to flash. Parent W05 8ddd2391364b93fea94f6dcebda901d0a2768ecc. No firmware edits, hardware commands, binary publication, or merge.

## Dependency audit

Read main AGENTS / ARTIFACTS / WORKSTREAMS / validation (blobs 8bf6af52db5fbd6db86fe2fd512f356d37aad1de / fd50dd7b591af24c2d36035196b1064f5dc05f66 / ab2e756ad8f23440892f12a266def687b9cb636e / 13d4a1d39c65cdeb33d8f3cf91212a7468299356). W08 PR10 ff5a35f5efcd0e052394acf75b3a568b4dea43fa W08.11 capacity handoff; W01 PR14 c08886282d6ab15104170d5fd7c2eeb522e4cdb7 Phase22A.6f/DIAG.6e; W07 PR21 baf36c3fd55fc211ab6d5a468ad494fffa63337c W1 batch; W02 PR12 f96adee94ecadf98b7c0583657082099d9b72eba; W04 PR9 7054865681ff33fa59e364786c3957a1742c7557; issues 2/3/4/5/6/8/17. Emulator advanced from be49d258583bd2158720fd3b6b5fdd7a393a5ea2 E4B-DEFERRED-ATA to c32c27f914292e00a3e53ffcb5b824b59c4436c0 E4B-WRITE (ABI13 unchanged). Both heads have native core blobs cpu.c fc454e39a52196a853cb98d40373ffd833140146, cpu.h 54e6e1084eeaca3e736063d982852581e75d5251, w1_cpu.h 6531553378c6b952ba20e4a86b016140fcd49eb8. Actual newest core used for fresh W05 runs. W08 latest builder.py 59f5ece201417b64e4ed181304eb1e9fff249def, builder_v2.py abb340ea567dbd5ed0c45f7fca2dd67ed900d729, window1_codec.py b5acec43035105cb99af4f02c80df14c85ee09f3 unchanged from original W05 pin. W08 EXP04/hybrid not imported. No independent review submission and no matching push/PR workflow runs returned for W05 parent. No full Ghidra/upstream emulator suite rerun in W05.

## Independent image check and actual Python rebuild

Read owner-retained archive at 02e86fadfa8a4565642de6768beb4f3325f31f56 only; archive SHA256 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311. Independent ephemeral JS implementation of ZIP DEFLATE, CRC32, SHA256, outer CRC (reflected bit-by-bit, reversed word byte order, reverse result), W1 XOR decode/inner checksum and W2 manifest assembly. Three ZIP members CRC-verified; two complete SPI reads equal, 512-byte header equal; original SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Original/candidates each 10 outer and 2 inner checksums; W1 hashes equal expected; both W2 copies equal, footer mirrors and EXROMEND intact. Independent repeated builds same SHA, exact manifest-local changes and 32 dependent metadata bytes only, five invalid manifests rejected (wrong baseline, wrong expected bytes, overlap, single bank, approved status). No persistent JS source or binary export. Existing Python builder independently rerun twice with exact GitHub sources, all matching. Original-reference byte identical. 24 fetched source/manifest blobs verified in rebuilt isolated W05 workspace. GCC 14.2.0, Python 3.13.5. Initial shared sandbox stopped and command result lost; separate sandbox creation denied (account limit); restored only own new directory in later active environment, did not stop/restart sibling or use sibling data.

| Profile | SHA256 | Code bytes | Total diff |
|---|---|---:|---:|
| EXP02 | 59ce311be3970c4bd88a217ad13b94cb25a6c3b8f2828f7e4d8ec0c0095b8d47 | 10 | 42 |
| R1 | 015f006652e1de8135850acb1113c5889b7ae01477aabd80386ffa0decab7491 | 12 | 44 |
| R2 | b7848fadc4d1620a6ff61d0ad816d602d3cd7c078b6b996825b4a5b0c9b59dcf | 18 | 50 |

All 524288 B; configuration, suffix and decoded W1 identical. Only W2 offsets 20AD,20B8,6A99–6A9B and for R1 3E46, for R2 0AA0,3E3C,3E64 additional, both copies.

## Fresh native replays on ABI13

Compiled unchanged test sources with gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I emulator/core emulator/core/cpu.c TEST.c. Used rebuilt packed images and decoded W1 views; W08 native guard inputs are exact W2 payloads of length DF65. Positive test groups executed separately, no reinterpreted unknown hardware flags. W03/W04 source blobs e44ae62b8528a408662030df1fb776b611031690 / 221220d9849a318504eaa80177f3e6509eaa0ddb. W05 tests from parent. No fresh native negative controls or full repeat of all tests in this checkpoint (historical qualifications retain those results).

Basic group 10/10 PASS (both R1/R2):
- identity 82944 executions/3195136 instructions each, 0 candidate synthetic mismatches, 6912 reserved RPM passthrough.
- standby 204800+64+64 executions/1019072 each, all 1664 stock schedules prevented.
- parking 28816 pairs/3437248 each, 2048 loss-route, 128 explicit stop, 64 flush+standby preparation subset.
- W03 1664 pairs, 144704 instructions per variant, exact state/bus match; 352 high-LBA truncations and 128 synthetic port mismatches preserved, not repaired.
- W04 67584 pairs, 754160 instructions per variant, exact state/bus match; CC8E explicit boundary fixture, no real durability proof.

Recovery group 9/9 PASS:
- queue 1088 pairs/395456 each R1/R2; 96 conditional stale pointer counterexamples retained, actual reachability unknown.
- reset events 19072 pairs/2139200 each R1/R2; same actual local IRQ and shared descriptor reset effects.
- taskfile 11264 pairs/2119168 each R1/R2; E8 strict trap and explicit completion fixtures retained.
- identical W1 views: FD 10368 pairs/935040, SLEEP 1024/508192, selective 256 gates/14592 with 128 unlink-to-A6 traps and 8 init traps. Shared recovery preserved, not fixed.
Power group 3/3 PASS, combined command exit0: R1 147456 triples/167362560 instructions, 12288 corrected current flags; R2 147456 triples/167362560 instructions, 73728 corrected standard flags, 49152 other inputs unchanged; R2 MODE SELECT 245760 pairs/39425280 instructions, 3840 enable rejections, 3840 unchanged accepted, 238080 unchanged invalid. All exact prior positive summaries. Total 22 successful runs across 14 source tests, 403814240 retired instructions including both original and candidates; shared W1 executed once. This counts bounded test invocations, not full firmware coverage.

## Release decision

G0 digital input confirmed; physical SPI marking, voltage, capacity and external programmer full backup/restore not confirmed. G1 PASS for three narrow profiles. G2 bounded positive regressions pass as above; full autonomous cold boot, host UASP/BOT, actual port/RPM producer, UNMAP capacity, real write durability and detach-to-park not proven. W08.11 demonstrates 2048 injected out-of-capacity UNMAP ranges accepted locally by stock and EXP04; no fix included here. E4B-WRITE upstream reports 304 successful virtual requests/64 fault paths on original, explicit outbound bytes and virtual power loss; no physical DMA/USB or safe controller reset. G3 restore drill, G4 hardware, G5 soak, G6 review/approval open. Do not treat 12 CRCs or unchanged W1 as proof of hardware boot. R1 is the less aggressive first bench candidate, conditional on G3 and explicit owner approval, initially no HDD connected and only sacrificial media thereafter. R2 alters request acceptance and saved/default page reporting; retain separate experimental option. Neither is approved for deployment or important disks. No recovery or rail fix, no claim all bugs fixed.
