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
