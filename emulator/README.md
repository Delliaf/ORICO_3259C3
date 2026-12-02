# ORICO virtual laboratory — research only

Task [#15](https://github.com/Delliaf/ORICO_3259C3/issues/15). Worktree scope: emulator/ only.
Target: project 0565, 105.1.0.7, USB 152D:0561. Physical die and revision are not confirmed.

## E0: image intake (implemented)

Python 3.10+ standard library; from repository root:

```sh
python -m unittest discover -s emulator/tests -v
python -m emulator.memory.spi /path/to/binaries_only.zip
python -m emulator.memory.spi /path/to/orico_spi_1.bin
python -m emulator.memory.spi /path/to/local-modified.bin --expected-sha256 <64-lowercase-hex-digits>
```

The latter accepts only the observed 105.1.0.7 layout, including the original W1 extents. It verifies integrity, not validity or safety. No firmware or decoded blocks are written. Output is a JSON summary; code views are immutable bytes in the API. Original images, generated data and personal identifiers stay outside Git. Only regular files; never use a device path.

```python
from emulator.memory.spi import parse, read_source
image = parse(read_source("local/orico_spi_1.bin"))
w1_bank0 = image.code(0, 1)
w2_bank1 = image.code(1, 2)
```

These views are not a proven CODE address map. Selecting a bank/window in the API is not simulating a hardware bank switch.

## E1: runtime CPU and strict probe (implemented, partial ISA validation)

One-command native host build and tests (Python 3.10+ and GCC/Clang-like C11 compiler):

```sh
python -m emulator.tools.build --test
python -m emulator.runner /path/to/binaries_only.zip --bank 0 --window 1 --steps 10000 --trace
```

Use --bank 0/1 and --window 1/2 explicitly. --pc 0x1234 and --breakpoint 0x2345 are optional; --expected-sha256 selects an explicitly identified modified image. The probe returns JSON with PC, register summary, instruction coverage and optional trace. Exit 2 means an explicit unknown-operation trap; exit 0 means breakpoint or budget, not successful boot. No peripherals are invented. The Python API is emulator.runner.CpuSession (context manager, step(), state(), run()).

E1 uses the Phase14 C helpers with independent runtime opcode fetch, not generated firmware-specific lift. The flat code mapping remains experimental. See [E1 validation](docs/E1.md) for precise limitations and test evidence.

## E2a: explicit XDATA and experimental dual DPTR

Optional CLI profile: `--profile dual-dptr-experimental` (fixed pairs from Phase15; physical semantics not validated). The default flat CPU profile remains strict. In Python, create a `Bus` with explicit `Region` policies, attach to `CpuSession(..., bus=bus)`, schedule deterministic byte events, and use `snapshot()` / `restore()` to repeat instruction traces. No hardware addresses mapped by default. Rebuild the native library after ABI changes. See [E2a validation and API example](docs/E2A.md).

## E2b: interrupt arbitration and sparse CODE

Explicit experimental interrupt controller: see [E2b-IRQ](docs/E2B_IRQ.md). Sparse immutable CODE ranges, explicit unresolved ROM traps and bank/window context identity: see [E2b-CODE](docs/E2B_CODE.md). Native ABI v6 requires rebuilding the shared library. Unknown ROM is never simulated as successful execution. Physical bank-switch and IRQ mappings remain unverified.

## E2b reset and E3a virtual medium

See [E2b-RESET](docs/E2B_RESET.md) for configurable synthetic reset and optional independent uCsim instruction comparison (`python -m emulator.tools.differential`). See [E3a virtual medium](docs/E3A_MEDIA.md) for sparse per-drive copy-on-write sectors, cache/FUA/FLUSH, model power loss, TRIM and fault injection. Medium is standalone and in-memory, not connected to actual SATA controller MMIO.

## E2c and E3b: P-code validation, persistent media and ATA

[Explicit MOVX page hypotheses and Ghidra comparison](docs/E2C_PAGE.md): opt-in CLI/API profiles `page-a0-hypothesis` and `page-96-hypothesis`. Defaults still trap unresolved paged MOVX. Reproduce with `python -m emulator.tools.ghidra_compare /path/to/ghidra` after installing the pinned PR21 profiles.

[Persistent virtual media and abstract ATA](docs/E3B_FILE_ATA.md): dedicated SQLite sparse overlay, transactional FUA/FLUSH/TRIM, restart/reopen and independent explicit ATA ports. No physical SATA link or firmware MMIO transport yet. SMART is synthetic and makes no health claim.

## E3c: timed dual-port queues and DMA buffers

[Deterministic command scheduling and DMA](docs/E3C_QUEUES_DMA.md): abstract NCQ tags, independent ports, overlap and FLUSH barriers, explicit timeout/abort/reset/link events, bounded scatter/gather buffers, and in-memory queue snapshots. No SATA FIS/MMIO, actual DMA registers or IRQ linkage. The report includes a runnable synthetic example and a bounded analogue of the PR11 timeout incident.

## E4A / E4C: original code execution and SPI PIO

[Original-image checkpoint](docs/E4A_ORIGINAL_E4C_SPI.md): verified baseline, eight original reset-entry traces, up to 25081 instructions before the next explicit fault. Run `python -m emulator.tools.boot_probe /owner-local/binaries_only.zip --out /owner-local/new-report` (outside source tree). `python -m emulator.tools.spi_probe /owner-local/binaries_only.zip --out /owner-local/new-spi.json` executes original W2 A22A in both banks with explicitly synthetic SPI responses. No full boot, physical reset mapping or hardware validation. See sanitized summaries in docs/results/.

## E4A-IE / IRQ: original interrupt entry

[IE/IRQ checkpoint](docs/E4A_IE_IRQ.md): ABI6 explicit `ie_map` candidate A8 byte/bit latch and per-source eligibility; strict default unchanged. Original W2 reset entry reaches E8 after 25083 instructions under explicit scratch+IE hypothesis. `python -m emulator.tools.irq_probe /owner-local/binaries_only.zip --out /owner-local/new-irq.json` validates original four W2 vector/prologue paths and stops on first unknown XDATA read. No physical IRQ binding, complete ISR or full boot claim.

## Design and milestones

| Stage | Acceptance | Status |
|---|---|---|
| E0 | SHA, both banks, 10 outer CRCs, two inner checksums, read-only synthetic tests | implemented; original baseline verified in E4A |
| E1 | Runtime byte fetch, standard ISA, explicit traps, independent CPU tests | implemented flat probe; incomplete extensions/semantic validation |
| E2 | CODE/IRAM/SFR/XDATA routing, dual DPTR, reset, IRQ and ROM boundaries | partial: explicit bus, experimental dual DPTR/IRQ, sparse CODE/ROM traps, replay; synthetic reset; physical map, timings and ROM open |
| E3 | Deterministic clock, virtual ATA disks with image/snapshot/cache/fault semantics | partial: persistent media, abstract ATA, timed NCQ queue and DMA buffer model; physical transport open |
| E4 | Evidence-linked controller DMA, USB BOT/UAS and independent port events | partial: original reset-entry probes and bounded SPI PIO; physical MMIO/USB/SATA open |
| E5 | Boot and all 18 scenario outcomes; differential regression original vs modified | open |

Never substitute a high-level SCSI responder for actual execution of firmware and claim end-to-end equivalence. Hardware models must distinguish observed effects, inferred behavior and experimental assumptions. See [E0 handoff](docs/E0.md), [E1 handoff](docs/E1.md) and [regression matrix](docs/scenarios.md).

### E4A-ISR original handler matrix

See [E4A-ISR](docs/E4A_ISR_MATRIX.md) and `python -m emulator.tools.isr_matrix /owner-local/binaries_only.zip --out /owner-local/new-isr.json`. All four original W2 handlers reach RETI under some explicit synthetic status fixtures; other branches trap rather than invent hardware replies. No physical acknowledgment semantics or IRQ routing claim.

### E4B events and ATA payload processing

See [E4B event bridge and checksum probes](docs/E4B_EVENTS_ATA.md). PeripheralLab connects explicit virtual ATA completion routes to CPU/IRQ and retains real errors. Original W2 handlers execute on events; original W1 checksum loops process virtual IDENTIFY/SMART data. Requests and payload copy are harness-driven, not original transport. Physical routing, DMA, USB and complete boot remain unresolved.

### E4B taskfile producer

See [E4B taskfile checkpoint](docs/E4B_TASKFILE.md). Explicit AA/BA opcode capture; original W1 taskfile copy feeds virtual ATA decoder/scheduler and original W2 ISR via separate experimental sessions. 1024 C-reference copy comparisons and 176 chains. No physical trigger, bank/port mapping, DMA or USB transport proof. Rebuild ABI7 before running.

### E4B response readback and descriptor

See [E4B readback](docs/E4B_READBACK.md). Original W1 response prefixes return status/fields and prepare source, destination and length. Explicit ABI8 readback profile, validated bounded harness copy of actual virtual ATA payload after original W2 RETI. 960 C-reference readback cases and 288 payload chains. No automatic hardware DMA, actual completion token or queue cleanup inferred. Rebuild ABI8 before running.

### E4B original service queue

See [E4B queue](docs/E4B_QUEUE.md). Original W1 circular-list helpers and service submission reach actual RET; original readback and queue cleanup reach common 8272 on explicit successful ATA/IRQ response. 284 list calls and 256 service scenarios. No physical completion token producer, autonomous DMA or host completion inferred. Rebuild ABI9.

### E4B completion producers and response prefix

See [E4B completion](docs/E4B_COMPLETION.md). Original W1 A7AA/A430 generate markers under explicit flag fixtures; original 73F4/76A6 choose response branch. 1879 producer/discriminator cases, 352 service chains incl. 64 hypothetical local error callbacks with real W2 trap retained. Original response 8272 reaches SFR8F strict integrity boundary; observed synthetic payload/trailer overlap. No physical invocation, CRC engine or host transfer. Rebuild ABI10.

### E4B response integrity (recovery checkpoint)

See [E4B integrity](docs/E4B_INTEGRITY.md). ABI11 explicit 8F=10/FB stream fixture and separately opt-in host CRC hypothesis; original finalizer executes to RET. Pre-loss 4608 original cases plus replay, 103/103 Python, 590948 C checks and ASan/UBSan PASS. Disposable lab lost before export; restored source requires rerun, not certified. No physical CRC or host delivery. Rebuild ABI11.

### E4B nested finalizer and dispatch

See [E4B finalizer](docs/E4B_FINALIZER.md). ABI11 recovery revalidated: 103/103 Python,590948 C,4608 original finalizer cases and matching packet digest. New original nested return frames verified in 96 service chains, plus 25 bounded 99A2 cases; no physical CRC or host delivery.

### E4B original request gate

See [E4B request](docs/E4B_REQUEST.md). ABI12 explicit F2/F3 and 8F=03 write fixture; original gate 1536 cases and 96 gate/99A2/management/finalizer chains, independent optional host CRC preflight. No physical integrity engine, automatic callback or USB delivery. Rebuild ABI12.

### E4B original deferred ATA

See [E4B deferred ATA](docs/E4B_DEFERRED_ATA.md). ABI13 explicit B9/F5/BB fixtures, original request gate and dispatcher connect to original deferred ATA handlers; 288 gate cases,48 successful local chains,16 retained W2 fault chains. No autonomous callback, physical integrity/DMA or USB delivery. Rebuild ABI13.

### E4B virtual-media write durability

See [E4B write](docs/E4B_WRITE.md). 16 original service-command sequences, 304 successful local responses, 64 retained failures, 80 target virtual power cycles on memory/SQLite stores. Explicit outbound data and fresh CPU sessions; no physical DMA, USB or hardware durability. ABI13 unchanged. Repeat matrix unconfirmed after sandbox stop; exact source blobs verified.

### E4B persistent service laboratory

See [E4B persistent](docs/E4B_PERSISTENT.md). One fixed F7 or FD route per instance, persistent W1/W2 CPU and scheduler/media, original ABF1 indirect callback dispatch. 1280 dispatcher cases,16 sessions/240 successful commands/16 retained faults; repeat identical. FD C4 readiness and EA5B inhibition explicitly observed. ABI13 unchanged; no autonomous hardware scheduler, physical DMA or USB.

### E4B original main loop

See [E4B main loop](docs/E4B_MAIN_LOOP.md). ABI14: actual root E7D9 and service E792 initialized, actual 93C3 ring selection and return frames, accepted gate tail and idle unregistration. 16 persistent sessions,2992 original loop turns,240 successes/16 retained faults, explicit receive/completion and FD readiness events. 110 Python/598884 C/ASan+UBSan PASS. Not full cold boot, physical DMA or USB. Rebuild ABI14.

### E4A original logical startup and booted service

See [E4A startup](docs/E4A_STARTUP.md) and [intervention registry](docs/INTERVENTIONS.md). ABI15: original W1b0 logical PC0000 through complete 93A2 call sequence to93C3 (27955..28662 instructions), actual SP5F/root+background ring; 8 booted service sessions,104 successes/8 retained faults. Separate W2 startup25636 instructions then strict C017/XDATA0000 trap. Explicit config delivery/UART completion/receive/completion/readiness remain. No physical reset or ordinary USB/SCSI proof. Rebuild ABI15.
