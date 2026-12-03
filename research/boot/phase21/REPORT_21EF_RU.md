# Phase 21E/F — MPTool, OMV and SPI PIO comparison

Resource pin: 1c3b91a1f4e70e2ae8020f0b9eb01882ca414166. Static analysis only. No vendor application, script, device command or ROM extraction executed.

## MPTool
Verified ZIP SHA256 604fdddbcadfdf2fb610586a4368f555be6fcce69da09237716b05714e9d945e; EXE 94854107e41e3565004274694fe4fc85ee6c85e3176885089d6c1ed514633774. Old owner-local EXE 1.16.14.1 SHA256 1d48dc6081383e9567c0ec5f4e244e7ac0503e5d33105bec0e6e9aff0551294c. PE resource payloads individually hashed: JMB329FW unchanged, six JMS56x MFG resources changed (561 ROM0/1, 562 ROM0/1, 563 ROM1, 565 ROM1), one JMS577 resource added. MFG names do not prove physical Mask ROM contents. New MFG code not yet decompiled.

Only JMMassProd.ini found in this ZIP, no separate CloudShell2.ini. Sanitized selected flags in JSON, including EnEEPROMUpdate=1, EnFWUpdate=1, EnCloneProduct=0, StandbyTimer=20, EnJMS561StandbyTime=1. These are configuration-template values, not verified target NVRAM fields or timer units.

x86 VAs (not 8051): EEPROM and firmware flags referenced 40445A/411D53 and 4044D9/411DD2; clone 404C68/411BD6; timer 4055EE/413298; timer enable 4059CF/413C74; EEPROMOnly 403B1D/410FFB; EnSNfromHDDSN 413CEC. EEPROM/firmware flags reach same virtual configuration API at distinct calls 40449C/40451B. Clone validation path 40E2E5..40E3CF compares BE32 words at file offsets 1FFFC and 3FFFC. Mode boolean from virtual call 40E2F3: nonzero rejects equality, zero rejects inequality, consistent with error strings. This is a bounded discriminator, not all validation or a safe image-conversion method. Exact preservation of individual configuration and target write ranges remains open. Do not run MPTool against the device.

## Historical OMV workaround
ZIP SHA256 b4addcdf5bf3677a6294cf28033a89eb4315e2a806b2f0ad7378f57b880a5d03; script SHA256 356f83c18521e9d52ebf887bfb2c99f0dd5d338051bfb1228aa5fbf38fc5a752. Static inspection: edits three PHP files in place, replaces -x/--xall with explicit log list retaining devstat and sataphy and omitting explicit scttemp and scterc. Not run. No proof that implicit commands or devstat are always safe, or that these caused the ORICO incident.

## Comparative JMS578
External source pin https://github.com/BertoldVdb/jms578flash/tree/30a91997f7d3a96b128041dbfa046c8536095887 . Read README, image/crc.go, image/image.go, jmshal/firmware.go, xdata.go, spi.go, firmware_hook.go, asm/dumprom.asm. No copied upstream source or operation. README explicitly warns destructive ROM extraction; forbidden. Different layout and ROM ABI; do not transplant. image/crc.go offers independent comparative support for DWORD byte reversal and CRC convention, not a proof of identical image formats.

jmshal/spi.go provides roles for XDATA 7140 (write FIFO), 7141 (readback index queue), 714C (start/poll), 7150 (readback base), 716D (possible DMA size control, weaker). ORICO W2 A22A..A281 uses the first four in precisely corresponding sequence: write input and 3 zeros, queue indices 0..3, D954 starts 714C=1 and DEDE polls to zero, read 7150..7153 into 347A..347D. D843 writes 716D then calls wait; exact bit semantics unproved. CFE8 reads 714C bit0. No confirmed shared physical ROM mapping.

Synthetic VM test against hash-verified original W2, both copies equal: all 256 input values x 4 busy durations x 3 response patterns = 3072 exact traces; permanent busy consumes 250-instruction harness budget without output writes or return. Repeat JSON identical. This supports candidate shared register roles, not hardware validation or guaranteed firmware timeout. Harness budget is not an implemented device timeout. Real hardware wait, reset, watchdog and safe recovery remain open.

## Reproduction
Use original hash-verified archives and isolated workspace. 
- python3 mptool_survey.py <MPTool ZIP> <OMV ZIP> out21b/mptool_summary.json [old owner-local EXE]
- PYTHONPATH=<prior phase10 VM directory> python3 spi_pio_probe.py <owner-local baseline ZIP> out21b/spi_pio_summary.json
- x86 static disassembly via objdump -d -Mintel, inspect bounded VAs above.
Both output JSON files reproduced byte-for-byte. No firmware target compilation, no real device tests.
