# E3c — deterministic dual-port command queues and DMA buffers — 2026-12-02

Issue #15 / PR #16. Parent 0bc0357f7298498a301182a243bb8120c870236b; source checkpoint e5a453714014d2452f3562dcd3dd71389a60ba18. PR base db5264c15f0b27717d10fb68461862c2f5b2a668; target 0565 / 105.1.0.7 SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Read current main AGENTS blob 619c9bf636c4dd3d06ae2ca2b6f1546baf87fb0b, WORKSTREAMS blob 394a280d790e486bbf1863985281138f84828276; live W01 PR14 4deeee60e2903803fc81471d4d530b720e929251 and Phase18 HANDOFF (generic pointer/ABI evidence, not physical queues/DMA); W04 PR9 7054865681ff33fa59e364786c3957a1742c7557; W05 PR11 787f7075db9b2cf72ec6f4cabb891ec4d00784ed; Ghidra PR21 2d52a8a358b285b3ab11bc1b98b138f23e17a5ec unchanged. Original input not present. No new physical semantics inferred.

## Contract
- Scheduler: two independent physical port indices, configurable depth 1..32 per port, 5-bit tags, monotonically increasing submission serial to reject stale completions/abort requests. Pending plus unread completions consume slots; duplicate tags and overflow reject without accepting a command. Same tag on different ports is legal. This is a conservative synthetic admission policy, not hardware NCQ queue-depth discovery. IDENTIFY does not yet advertise NCQ.
- Abstract READ/WRITE FPDMA (60/61) translated to existing LBA48 read/write and explicit FUA semantics; unsupported features rejected. Input fields are already decoded, not wire taskfile encoding. Disjoint NCQ commands can complete out of order; overlapping ranges serialize; nonqueued commands are full per-port barriers, including FLUSH. No cross-port barrier. FLUSH commits prior successfully executed cached writes, not previously failed/timed-out writes. Command success is not USB GOOD.
- Explicit abstract clock, per-command latency/deadline, hang (latency=None), deadline wins ties, same-tick processing in submission order within each phase, actual event insertion order retained. Advance skips idle time; deterministic under partitioning. Suspend prevents dispatch while deadlines continue. Abort, independent reset, global reset and disconnect create distinct failure completions, no late execution. Transport reset is not media power loss; disconnect/reconnect can explicitly request media power loss/on. Acknowledged durable data is not rolled back by transport reset. No actual rail/timer or 8051 cycle assumptions.
- Scheduler snapshot includes clock, serial, pending/completed queues, link/suspend flags, in-memory media and SMART enable state; validates state before restore. FileMedia scheduler restore explicitly rejected (no atomic two-store rollback). Snapshots are trusted in-process structures, not an untrusted serialization format.
- DmaAdapter: private bounded host buffer (up to 32 MiB), explicit immutable spans (up to 256), validates bounds, exact expected total length and non-overlap; reserves buffer regions across both ports until completion consumed. Captures write data at submission; scatters successful reads before returning completion from take(); failed/aborted/timed-out reads leave buffer unchanged. No wire PRD encoding, real controller DMA addresses, timing/coherence, host physical memory or IRQ linkage. Exclusive scheduler API ownership required; adapter snapshots not implemented. Non-data commands may use same barrier without descriptors.

## Reproduction
```sh
python3 -m unittest emulator.tests.test_scheduler emulator.tests.test_dma -v
python3 -m emulator.tools.build --test
python3 -m emulator.tools.differential
```

Example synthetic command path:
```python
from emulator.storage.media import Media
from emulator.storage.ata import AtaDevice, DualPorts, Request
from emulator.storage.scheduler import Scheduler, WRITE_FPDMA, READ_FPDMA
from emulator.storage.dma import DmaAdapter, Span
a, b = Media(16, name='port0'), Media(16, name='port1', kind='ssd')
q = Scheduler(DualPorts(AtaDevice(a), AtaDevice(b)))
dma = DmaAdapter(q, memory_size=4096)
dma.write_memory(0, b'A'*512)
t = dma.submit(0, 3, Request(WRITE_FPDMA, lba=2), (Span(0,512),), fua=True)
dma.advance()
assert dma.take(0,3,t).result.ok
t = dma.submit(0, 3, Request(READ_FPDMA, lba=2), (Span(512,512),))
dma.advance()
assert dma.take(0,3,t).result.ok and dma.read_memory(512,512) == b'A'*512
```

## Actual results
ATL temporal-dev-server, isolated /workspace/orico-lab/e3c-queues (copy of e3b-emulator source; shared sandbox and Ghidra untouched). GCC 14.2.0, Python 3.13.5, uCsim 0.8.15. 15/15 targeted tests in 0.085s, full build 71/71 Python tests (14.799s) and 567644 C step/trap checks across 9 groups PASS, uCsim 264/264 PASS. Previous E2c Ghidra 8192 cases and C ASan/UBSan PASS; no C changes, not rerun here. One initial incident assertion expected reversed equal-tick completion order; corrected test and changed log contract to actual insertion order, distinct global-reset status. All tests rerun. Cases cover 64 outstanding tags across two ports, deterministic bulk vs one-tick advance, overlapping/disjoint ordering, FLUSH and power loss, stale serials, queue saturation, hang/deadline ties, suspend/resume, per-port and global reset, disconnect, errors, replay, persistent media reopen, DMA scatter/gather/bounds and cross-port isolation.

S18 analogue: PR11 host LUN1 READ(16), LBA 0x606608, eight sectors, timeout then other LUN abort. In synthetic test, deliberately assign port1, abstract deadline=15 ticks (not seconds), port0 FUA write due tick16. With independent timeout policy, port0 succeeds and data survives; with explicit global reset after timeout at tick15, port0 aborts, never writes. This compares desired isolation against explicitly injected global reset, not a reconstruction of actual firmware causation, LUN routing, USB disappearance or NTFS behavior. Existing committed sectors remain unchanged. No stock/modified firmware execution or end-to-end acceptance of S18.

Verified Git blobs from executed ATL bytes: storage/scheduler.py 616b2371af2a0841e94e7f2486608391b640c77c; storage/dma.py 166b0a2f8d3d333323cf2931915228b981e8e9b2; tests/test_scheduler.py 7a9b59d5b5852ca2f585f68ac597341f6740c19f; tests/test_dma.py 17d28056146ae18cd0b968e3528701414583ff3a. Atomic source commit, no generated images or private inputs.

## Next
E4: protocol framing (SATA FIS, NCQ completion/error and DMA descriptors), explicit controller event interfaces and evidence-bound MMIO/IRQ link, then USB BOT/UAS. Remaining E2: timer/watchdog, hardware register map, actual ROM/bank selection. Full firmware-driven S01–S18 NOT RUN; do not promote model-level tests to silicon evidence. No hardware/firmware, root coordination or CI changes, no merge/release authorization. Revert bounded E3c source/docs commits to roll back.
