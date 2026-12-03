# Current status — 2026-12-01

Baseline audit 0.1 imported. State: **research-only, no approved image**.

| Stream | State | Next concrete step |
|---|---|---|
| W01 Image/CRC/boot | static baseline established | prove physical flash size, mask ROM and active-bank behavior |
| W02 Identification | candidate, synthetic test | trace source of RPM and LUN→port map, review VPD |
| W03 TRIM | partial proof | trace lengths, bounds, mapping, error completion and policy |
| W04 Write/cache | partial proof | trace WRITE/NCQ/FUA/FLUSH to final host completion |
| W05 Reset/recovery | open | trace USB disconnect and SATA reset, LUN isolation |
| W06 Hardware | blocked | establish isolated test rig, SPI marking/voltage, recovery |
| W07 Tooling | initial offline audit | pin hashes, independent verification, reproducible tests |
| W08 Integration | blocked | release gates require hardware evidence |

Current owner report: two 4 TB WD40EFAX SMR, cache disabled on both via SMART, volumes not dirty at last check. This does not prove durability. Prior ATA errors and NTFS journal write failure; causality unresolved. No active hardware experiment or background agent is implied.

Priority: W04/W05 and W03 in parallel, W02 separately; W01/W07 support all. No production flashing before W06 and validation gates. See [finding index](docs/findings/INDEX.md).

## Work queue

- [W01 — issue #1](https://github.com/Delliaf/ORICO_3259C3/issues/1)
- [W02 — issue #2](https://github.com/Delliaf/ORICO_3259C3/issues/2)
- [W03 — issue #3](https://github.com/Delliaf/ORICO_3259C3/issues/3)
- [W04 — issue #4](https://github.com/Delliaf/ORICO_3259C3/issues/4)
- [W05 — issue #5](https://github.com/Delliaf/ORICO_3259C3/issues/5)
- [W06 — issue #6](https://github.com/Delliaf/ORICO_3259C3/issues/6)
- [W07 — issue #7](https://github.com/Delliaf/ORICO_3259C3/issues/7)
- [W08 — issue #8](https://github.com/Delliaf/ORICO_3259C3/issues/8)

Baseline audit and original scripts imported; original script blob hashes compared with local archive and matched. Local baseline audit and fragment tests rerun successfully on original input. New offline CI configured; remote CI result not yet verified. No hardware testing performed in this repository initialization.
