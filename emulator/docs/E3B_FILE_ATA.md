# E3b — persistent virtual media and abstract ATA command boundary — 2026-12-02

Issue #15 / PR #16, parent E2c docs e475c8a548822ed3b305c54444af6ffa63441d92, source checkpoint d5570c2cbee558dcf09fc3e77fd6e19adaea46ea. Existing PR base db5264c15f0b27717d10fb68461862c2f5b2a668; target 0565 / 105.1.0.7 SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Same main AGENTS / WORKSTREAMS and live W01/PR21 pins as E2C_PAGE. No new silicon semantics inferred. Linux hdreg.h checked for standard READ/WRITE EXT, DMA EXT, IDENTIFY, FLUSH, SMART and SET FEATURES numbers; abstract ATA responses are not original bridge firmware execution.

## Contract
- FileMedia: exclusively created dedicated directory, regular SQLite overlay.sqlite3, magic/application ID/version and exact medium identity checked, immutable base bytes never written. SQLite 3.46.1 rollback journal DELETE, synchronous FULL, transactions and generation checks. Durable updates committed before acknowledgment. Failed transaction quarantines session, discards volatile cache and returns persistent-io-error; reopen to establish actual state (failed commit may be ambiguous). No silent retry. Volatile cache is not persisted; power loss/close discards dirty sectors, FUA persists only addressed sectors, FLUSH persists all dirty data. Cache configuration/fault injection are runtime-only across reopen. Snapshot restore explicitly changes persistent overlay in a transaction. Single active session per store expected; stale writers rejected, concurrent reads are not coherent. No raw image export/mount, physical disk access or guarantee for host storage/power failure beyond tested SQLite semantics. Base bytes must be supplied again on reopen. SQLite database is sparse, not a sector-for-sector raw image. Linux tested; Windows not yet validated.
- Media.trim_ranges validates all ranges before mutation, at most 64 descriptors and at most 65536 total sectors; FileMedia commits all descriptors in one transaction. Explicit zero-after-TRIM policy is synthetic, not a general ATA guarantee.
- AtaDevice/DualPorts: independent command-level devices, explicit physical port indices, no inferred LUN alias. ATA READ/WRITE and DMA 28/48-bit variants, WRITE DMA FUA EXT, FLUSH/EXT, IDENTIFY, SET FEATURES cache enable/disable, single-block DSM/TRIM, SMART enable/disable and READ DATA. 28-bit zero count=256; 48-bit zero count=65536, bounds checked. IDENTIFY synthetic capability words, capacity, checksum, explicit RPM (SSD=1; HDD/SMR configurable), TRIM separate from rotational type. SMART returns synthetic revision/empty vendor attribute table with checksum, no health claim; RETURN STATUS and unsupported commands ABRT. Errors explicit ABRT/IDNF/UNC; offline/timeout/persistence failure produce no ATA success status. All responses are synchronous abstraction; no actual SATA FIS, taskfile register layout, DMA memory transfers, NCQ, link timing, interrupts or USB status. SMART enable state not yet in full device snapshot.

## Reproduction
```sh
python3 -m emulator.tools.build --test
python3 -m emulator.tools.differential
python3 -m unittest emulator.tests.test_ata emulator.tests.test_file_media emulator.tests.test_media -v
```
Example, creates only a new synthetic store under a temporary directory:
```python
from tempfile import TemporaryDirectory
from pathlib import Path
from emulator.storage.file_media import FileMedia
from emulator.storage.ata import AtaDevice, Request, WRITE_DMA_FUA_EXT, READ_EXT
with TemporaryDirectory() as tmp:
    path=Path(tmp)/'virtual-disk'
    with FileMedia(path,8,name='port0',create=True) as medium:
        device=AtaDevice(medium,rpm=5400)
        assert device.execute(Request(WRITE_DMA_FUA_EXT,lba=2,data=b'A'*512)).ok
    with FileMedia(path,8,name='port0') as medium:
        assert AtaDevice(medium).execute(Request(READ_EXT,lba=2)).data==b'A'*512
```

## Actual results
ATL temporal-dev-server, /workspace/orico-lab/e3b-emulator. Python 3.13.5, GCC 14.2.0, SQLite 3.46.1, uCsim 0.8.15. 18/18 targeted media/ATA/file tests in 0.393s. Full build exit 0: 56/56 Python groups (33.925s), 567644 C step/trap checks across 9 groups. uCsim comparator 264/264 PASS. Previous E2c same-turn C ASan/UBSan 567644 PASS, Ghidra/native P-code 8192 PASS; no C changes since E2c. File tests include actual child-process os._exit and reopen, persistence of FUA/FLUSH, loss of unflushed data, lock failure/quarantine, stale generation, foreign-file rejection, persistent snapshot restore, maximum LBA. ATA tests cover mixed media, cache bits, 28/48 bounds, multi-range TRIM validation before mutation, unsupported/timeout/UNC response, port isolation and persistent command path. Original SPI and hardware validation NOT RUN; host machine power interruption NOT RUN; full firmware-driven end-to-end scenarios NOT RUN.

Tested blobs: storage/media.py 2a4dacd3fe082ab541ff1f0c0c5d0b8a00693687; storage/file_media.py 34a74e347fc4bc9fbc458e1db952978d178493aa; storage/ata.py b9144d26a56bd74db5fa3022201abf6aff004d75; tests/test_file_media.py c9dc434a5a36df05bb54155a561b23d965708972; tests/test_ata.py 8b0d3af71a6feac706e3bc7da39416b422e54426. All match the tested ATL bytes, committed atomically. No proprietary inputs or generated overlays committed.

## Handoff
Next E3c/E4: timed two-port command queues and deterministic completion/fault/abort/reset, NCQ tags and DMA buffers; connect only to evidence-bound controller MMIO and IRQs, then USB BOT/UASP. Need actual original SPI and verified mapping/ROM for firmware-driven execution; E2 timing/watchdog remains open. E2c cross-model result sent to #20 without silicon confidence upgrade. No live hardware, no firmware change, no CI config change, no merge/release approval. Revert bounded E3b source/docs commits to roll back.
