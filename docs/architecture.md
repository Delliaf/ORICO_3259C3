# Architecture and naming

Observed target: ORICO 3259C3, USB 152D:0561, UASP, 2 LUNs, reported internal project 0565. Physical chip marking and revision not confirmed. Version bytes 69 01 00 07 interpreted as 105.1.0.7. Baseline is device-specific, not universal.

| Flash range inclusive | Observed/interpretation |
|---|---|
| 00000–0FFFF | bank 0 header/config/Window 1 |
| 10000–1FFFF | bank 0 Window 2 code/data/footer |
| 20000–2FFFF | bank 1 header/config/Window 1 |
| 30000–3FFFF | bank 1 Window 2 code/data/footer |
| 41000–46FFF | individual config pages, with gaps |
| remainder | preserve; USB zero reads do not prove physical empty flash |

CPU 0xNNNN -> Window 2 bank 0 offset 0x10000+CPU, bank 1 0x30000+CPU. IRAM, XRAM, MMIO, SCSI and ATA are different address spaces. CPU 0xDF65–0xFFEF looks zero-filled but not proven executable free space. Never patch these areas without memory-map proof. See audit §§2–4 for CRC and dispatcher.

Use neutral symbol names until provenance established; document access width, units, endian, owner, evidence and confidence. Treat physical port vs logical LUN as different values.
