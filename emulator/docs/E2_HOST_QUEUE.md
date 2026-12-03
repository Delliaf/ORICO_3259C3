# E2 — asynchronous host-task ownership (offline reference)

2026-12-03, existing #15 / PR16, continuation scope #7389871830. Parent ba01f9b61600d0cea0a5a3139abcbb214f375a4d, first linked checkpoint 04e622258c04e1399c7e347ae258412160b34f6d.

## Scope and design

HostQueue accepts bounded semantic read/write/whole-medium flush tasks over the existing exclusive DMA adapter. Explicit two-LUN permutation and globally unique live host tags, fixed disjoint per-tag buffers, separate scheduler serials, immutable data, retained ownership until the consumer takes a result. Submission rejection rolls back the staged host-buffer bytes. A pending abort, LUN reset, disconnect or timeout is not a successful command. Already-completed results remain owned until taken; reset alone does not rewrite a completed result. Same-LUN overlapping requests and flush barriers use existing scheduler semantics. Peer progress is independent in the virtual model. No real device I/O.

This is a semantic host queue, **not** USB UAS command/status/task-management IUs, endpoint streams, actual SCSI dispatcher, physical NCQ mapping, or original W1/W2 execution. Existing DMA/ATA/media models are shared dependencies, not an independent hardware oracle. In-memory snapshot validation checks owner/route/serial/request/spans and pending FUA; completed FUA provenance is not independently authenticated by the lower-layer completion. Snapshots are structural, not authenticated or cross-timeline generation proofs. No multi-threaded admission, physical power loss, actual host reset protocol or wire compliance claim.

## Executed

Permanent source-only lab using orico-run emulator; Python 3.12.3. Detached fa91e34 retained, no reset or sibling changes. All existing 15 affected storage/source/test blobs checked exact against parent ba01f9b; new source/test blobs read back to GitHub. No private originals, diagnostics, firmware, or hardware used.

- First checkpoint: 4/4 new unittest groups PASS (0.025s).
- Linked second stage: 6/6 new groups PASS (0.492s).
- Final affected run: 56/56 groups PASS (1.381s), command:
  `python3 -B -m unittest emulator.tests.test_host_queue emulator.tests.test_bot emulator.tests.test_scsi emulator.tests.test_dma_replay emulator.tests.test_dma emulator.tests.test_scheduler emulator.tests.test_ata emulator.tests.test_media emulator.tests.test_file_media`.
- Four mapping/peer order and FLUSH barrier cases; 16 mapping/victim/fault combinations with exact snapshot replay across different tick partitions; seven malformed snapshot controls, stale-ticket abort/take and admission rejection controls; truthful read UNC and out-of-range CHECK. Four completed-result ownership/reset cases. Four separate actual child-process abrupt exits on temporary pairs of file-backed virtual disks (both LUN routes and both victims); parent reopens each file and checks durable FUA and flushed blocks, canceled and unflushed sectors remain zero. Flush completion left unread at child exit; no durability inference from mere GOOD.
- Source SHA256 67269c0236cb8f7275364566d3c92b5c8db12265176950fe831d244955a86cd0; final test SHA256 cf3070159821db15c192ec21da20fbcb906d5473b106b27fb541669d9a3a4892.

## Next

GHIDRA's owner-authorized original processing route is reported in #7389005829, but cross-role scratch use/transfer is not automatically authorized. Request #7389851456 for explicit EMU-isolated original source/input route; no copying sibling scratch. Priority once permitted: exact native original mode6 reset-to-return twice, actual caller/foreground integration and W01 Phase24B/C bounded differential. Current source-only work does not close F03/F05 formal blockers or qualify physical/firmware behavior.
