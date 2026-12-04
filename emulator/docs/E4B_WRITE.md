# E4B-WRITE — original service commands and virtual-media durability — 2026-12-02

Issue #15 / PR #16. Parent be49d258583bd2158720fd3b6b5fdd7a393a5ea2; tested source 919335b8b8745b40459f41add64ae379d68dc419. Target project 0565 / 105.1.0.7. Read main AGENTS 8bf6af52db5fbd6db86fe2fd512f356d37aad1de, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66, WORKSTREAMS ab2e756ad8f23440892f12a266def687b9cb636e, README/STATUS/ROADMAP/findings/architecture/workflow. Live W01 PR14 c08886282d6ab15104170d5fd7c2eeb522e4cdb7 (Phase22A.6f), Ghidra PR21 baf36c3fd55fc211ab6d5a468ad494fffa63337c (W1 batch), W04 PR9 7054865681ff33fa59e364786c3957a1742c7557 and W05 PR11 8ddd2391364b93fea94f6dcebda901d0a2768ecc handoffs. W04 physical FLUSH/FUA and W05 parking semantics remain unresolved; no firmware patch or implementation imported.

## Environment and scope
Separate /workspace/emulator-write-lifecycle in running orico-w07-ghidra ATL, copied previous own source and read-only input. No restart or sibling modifications. Python3 and GCC from restored ABI13 environment (3.13.5 / 14.2.0 previously recorded). Original parser verifies raw SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f; resource pin 02e86fadfa8a4565642de6768beb4f3325f31f56. No original images, private output, or virtual disk stores committed. ABI13 unchanged.

Extend original lifecycle helper with optional explicit Request, virtual media pair and reset_after. W1 request gate, original 99A2 dispatch and scheduled A340/A51C ->74DC/6F4B, original taskfile and queue, explicit virtual ATA, separate original W2 ISR, original W1 completion/readback/queue cleanup and full finalizer execute using prior fixtures. Original captured taskfile decoded and compared to expected Request before submission. For mode0 write/no-data commands the actual virtual Result must have zero payload, mode2 single-sector read returns 512 bytes and retains prior bounded 464-byte response copy. Request bytes and outbound sector are separate explicit fixture inputs; packet itself does not contain a full write sector. No physical DMA or autonomous dispatcher inferred. Each command uses a new bounded CPU/session/scheduler on shared Media/FileMedia objects; not continuous firmware main-loop execution. Reset after successful W2 RETI and before W1 completion is the virtual scheduler reset_port operation, not original reset routine execution; it preserves target and peer medium snapshots. No new native/core code.

## Durability sequence
16 independent sequences: 2 W2 banks x 2 original W1 service routes x 2 explicit ports x 2 backends (in-memory, SQLite FileMedia). A fresh pair of virtual HDD/SSD per sequence, each with synthetic initial durable sectors; the peer additionally has a dirty sector. One-sector commands at HIGH=0x1122334455 and adjacent sectors:
- Ordinary cached WRITE DMA EXT 0x35, READ DMA EXT 0x25 verifies immediate visibility, power loss restores old durable sector.
- Cached write then FLUSH CACHE EXT 0xEA; power cycle verifies persistence.
- Dirty unrelated LBA then WRITE DMA FUA EXT 0x3D; power cycle confirms addressed FUA sector survives and unrelated dirty LBA is lost.
- Cached write then SET FEATURES 0xEF feature 82 disables cache and flushes prior write. Subsequent ordinary write survives power cycle. Feature 02 re-enables cache. FileMedia cache policy is volatile on reopen; tests do not claim controller cache configuration persists.
- Dirty write then injected FLUSH error; SET FEATURES disable-cache with failed flush also fails without clearing dirty data or disabling cache. Injected FUA write error and timed-out ordinary write preserve previous durable/dirty sectors. After power loss failed flush remains non-durable, prior durable write remains intact.
- Other port snapshot checked after each command and reset; peer's dirty sector is not committed by target FLUSH/FUA. Separate explicit peer power cycle at end confirms only its durable sentinel survives.

304 successful original request-to-local-response commands, 64 expected faulted paths (16 each failed FLUSH, failed cache disable, failed FUA, timeout WRITE). 80 target virtual power loss/reopen cycles (5 per sequence), plus 16 separate peer power cycles. Successful W2 RETI and original W1 nested finalizer/outer RET, explicit CRC hypothesis and actual virtual ATA Result checked. Faulted W2 paths retain queued node, E799/E787 pending and original packet status A5, no generated response or fake success. ABRT for injected io-error, no status for timeout. Disk overlay/cache/online unchanged by failure except consumed fault entry; peer unchanged. No physical media error handling, actual drive power, write cache hardware behavior, USB transfer or physical durability confirmed. This is a joint execution test of the existing firmware fragments and explicit virtual-media contract, not an independent proof of W04 real controller semantics.

## Verification and publication
```sh
python3 -m emulator.tools.write_lifecycle_probe /owner-local/binaries_only.zip --out /owner-local/writes1.json
python3 -m emulator.tools.build --test
python3 -m emulator.tools.write_lifecycle_probe /owner-local/binaries_only.zip --out /owner-local/writes2.json
cmp /owner-local/writes1.json /owner-local/writes2.json
python3 -m emulator.tools.deferred_ata_probe /owner-local/binaries_only.zip --reference /owner-local/jm_deferred22.c --out /owner-local/old_deferred.json
```
First original write matrix exit0: 16 sequences, 304 successes, 64 expected failures, 80 target cycles. Full regression log confirmed 108/108 Python (136.392s) and 595044 C step/trap checks across17 groups. The combined command was still running when disposable sandbox stopped; second original matrix, report hash/comparison and prior deferred replay are NOT confirmed. Full report files unavailable after sandbox loss. ASan/UBSan, Ghidra/uCsim not rerun this checkpoint; native unchanged. Unlike prior recovery incident, exact three source files exported and their Git blobs verified against the tested workspace before stop:
tools/taskfile_probe.py 9ed30d227ffb4e735c13826b6de888dae32f49b0;
tools/completion_probe.py b2e251182a1322fe6c8fcd3bb42140eb16f73869;
tools/write_lifecycle_probe.py f036ac54bdfd3ad2813b92f0c9aae26e885be405.
The source commit is byte-identical to those verified files. Reproduce second matrix and prior deferred matrix at next checkpoint; no repeat-identical claim.

## Next
Persistent shared W1 session and actual callback scheduler E79C/E794/E795, real outbound buffer descriptor and DMA, W2 error recovery and W04 actual FLUSH/FUA/SCSI paths, SATA FIS/USB BOT/UASP. Investigate W05 stop/park with explicit disconnection vs power loss rather than assuming transport reset implies flush. Full cold boot, S01–S18 acceptance, NAS differential remain open. No original firmware or hardware, sibling workstream, CI, resource, root governance, merge or release changes. Rollback by reverting bounded source/docs commit; ABI13 unchanged.
