# E4A-W2-CALLER-REFERENCE — 2026-12-03

## Scope and reproducibility
Independent owner-local Phase16 translated C, unchanged, synthetic entry at 7C5C/SP6F. Not continuous native reset execution. Both W2 logical views, four PSW banks; explicit IRAM test seeds, bit13 clear, bit07 varied. Input 0002 all 256 values; 7054 FB plus 00/FF controls; 7058 00/10 plus FF. Missing inputs and permanent TI wait retained.
- Source: `emulator/tools/w2_caller_reference.py`, Git blob 67e755a366447e5ccc52de11b3c14f079a0865ca, SHA256 81517216b72a7d64992589102de202d2a5d40daa68adc0358297bc60219608dd.
- Sanitized report: `docs/results/E4A_W2_CALLER_REFERENCE.json`, blob d4150ec53bc2ebe8f1a6c7a61fd981961562d3e6, SHA256 5afe5aca6933bb006fac0e1ac30f9d818380ed6a6ce5b83d158ff77a07b69917, matrix 8af0ebea1847a89cb64280ad00e3be2e259636f9b6a4b329002d4c039bae1f3a.
- Pinned owner-local Phase16 archive SHA256 1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998; unmodified generated C SHA256 449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463. GCC Debian 14.2. Two full successful runs byte-identical.
- Reproduce: `python3 -m emulator.tools.w2_caller_reference /owner-local/binaries_only.zip /owner-local/ORICO_W01_Complete_Research_Phase16_UNIFIED.zip --out /owner-local/caller-reference.json`. Proprietary input stays outside Git.

## Observations
Original DB95/AD44/D695 and DD36/DD40 initialize fields; 21 specific XDATA bytes (3424..29,3513,3450,34A0,3510..12,350D..0F,7CDD,3422/23,4AC1/C2,7E25=14). IRAM34/45 clear; IRAM2F FF->60, IRAM22 20->01. Callback pairs 68:69=C6AC and 6C:6D=8618. Loop head 7C6F reached after 119 translated steps, SP6F. The explicit same-byte 7C72/7E25 readback is not an implicit hardware-ready assumption.

7C7E/0002 bit4 determines whether RMW is skipped. Otherwise 7C85/7054 OR10 writes at7C88, 7C8E/7C04=44, then 7C92/7058. When bit4 set and IRAM bit07 clear, original diagnostic branch executes seven TX writes and updates callback: DD40 clears3422/23, DCA2 saves prior C6AC there and installs DB06 in68:69. Otherwise callback remains C6AC. First test expectation of five TX writes was incorrect; corrected to seven before the two complete successful runs.

Actual 7CDA LCALL5AE6 and 5AEB JMP@A+DPTR reach first callback, SP71 with 7CDD return frame, IE04/DPS0; second callback8618 unchanged. Stop at computed entry, not body return.

## Results
8248 cases / 1235000 translated steps; 8208 computed entries (7176 C6AC, 1032 DB06), 32 expected missing inputs (7C72/7E25,7C7E/0002,7C85/7054,7C92/7058), 8 expected TI waits. Both views agree. No whole native loop, physical bus, timer, UART timing, or USB/ATA proof. Mode6 native adapter/30-case matrix/tests remain staged, not run; last full native regression is parent 149 Python/598884 C, subsequent context/publication targeted groups 3 PASS. Assigned ATL stopped; coordinator issue17 comment7375588118. No restart, merge, or hardware operation.
