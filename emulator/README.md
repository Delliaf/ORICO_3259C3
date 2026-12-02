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

## Design and milestones

| Stage | Acceptance | Status |
|---|---|---|
| E0 | SHA, both banks, 10 outer CRCs, two inner checksums, read-only synthetic tests | implemented; original input NOT RUN |
| E1 | Runtime byte fetch, standard ISA, explicit traps, independent CPU tests | open |
| E2 | CODE/IRAM/SFR/XDATA routing, dual DPTR, reset, IRQ and ROM boundaries | open |
| E3 | Deterministic clock, virtual ATA disks with image/snapshot/cache/fault semantics | open |
| E4 | Evidence-linked controller DMA, USB BOT/UAS and independent port events | open |
| E5 | Boot and all 18 scenario outcomes; differential regression original vs modified | open |

Never substitute a high-level SCSI responder for actual execution of firmware and claim end-to-end equivalence. Hardware models must distinguish observed effects, inferred behavior and experimental assumptions. See [E0 handoff](docs/E0.md) and [regression matrix](docs/scenarios.md).
