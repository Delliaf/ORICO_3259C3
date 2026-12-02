# W02 — F01/F02 identity and capability matrix

Baseline 105.1.0.7 SHA-256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f, base main db5264c15f0b27717d10fb68461862c2f5b2a668. Both Window2 copies equal up to CPU FFFB. CPU addresses below; flash +10000 / +30000. No physical I/O or image written.

## A — exact code and local execution

55D1–55E3: `90 78 0D E0 54 E0 FF C4 13 54 07 F5 40 24 4A F8 E6 F5 43`: reads a logical index from XRAM780D high three bits, stores IRAM40 and fetches IRAM[4A+index] into IRAM43. Do not equate LUN and port.

1B8F–1B9D stores R7 at XRAM[3FA9+XRAM3513]. Four executed cases confirm it writes only the selected entry for indices 0/1. This is the common TRIM-capability producer (preceding mode/3752-bit checks already described in audit). Consumers all read XRAM[3FA9+IRAM40], at operand locations CPU 2067 (VPD B0), 20A4 (B1), 2118 (B2), 496F (UNMAP gate). Each is currently 25 40 (ADD A,40) and in-memory candidate 25 43 selects the other index. 128 fragment executions across both versions; 16 of 64 original cases disagree with the synthetic physical-port capability oracle. These tests stop before capability response/UNMAP call; no proof of wrong real-disk I/O. Review W03 before changing gate. Changing VPD B1 alone does not fix those other sites.

CPU 20AD: 60 08 JZ versus candidate 80 08 SJMP; CPU 20B8: 40 versus candidate 43 in MOV A,direct. Execute original 20A1..20F9, branch-only (W08 structural candidate), and branch+index variant. All four flags, LUN/port in 0/1 independently, RPM table values 0,1,5400,7200 in both entries (256 cases per variant).

| Variant | Synthetic port oracle mismatches | Of these remapped |
|---|---:|---:|
| Original | 144/256 | 96 |
| Branch-only | 96/256 | 96 |
| Branch + index | 0/256 | 0 |

All 768 executions match their expected actual formula; mismatches are deliberate comparison to synthetic desired result, not hardware failure rates. In particular branch-only cannot establish correct HDD/SSD detection in all mixed-port cases. The candidate uses injected RPM values, not actual IDENTIFY parsing. 900 total bounded cases (768+4+128), Python 3.13.5, exit 0. Run: `python research/identity/probe_matrix.py local/input/binaries_only.zip`. Reuses baseline VM, no hardware or interrupts. No final candidate approved.

## B/C — RPM provenance still open
B1 reads XRAM4C00+2*IRAM40; alternate non-0E mode compares 4C00/4C02. Raw Window2 scan finds 4C00 only at CPU20DB and 92FB, 4C02 at 20D3 and 7151 (raw pattern hits, not evidence of writers); no literal 37B2 or 37B3. Computed DPTR accesses and bulk copy helpers still need tracing. Absence of literal addresses is not proof of no initialization. Do not invent ATA word217 provenance. Next trace indirect initialization or find read-only observable table; validate actual RPM with mixed HDD/SSD, empty port, hotplug and modes. Preserve unknown/reserved RPM handling.

## External references / power clues (W01/W05 handoff)
JMicron public product brief for JMS561U QFN76, rev 0.1.0, p5 pinout (visually checked): GPIO8/D1 PWR CNTL pin8, GPIO9/D0 PWR CNTL pin61, VBUS_SENSE pin16, RST# pin65. This is a related-chip document, NOT verification of ORICO board wiring, active polarity, GPIO MMIO or physical chip marking. Relevant to INC-20261201-175514. Source https://www.jmicron.com/file/download/972/jms561u.pdf . No probing or drive power toggling.

Vendor utility lead: independent 2026-01-27 JMS561U/0565 repair report describes 2033x MP Tool v1.16.16.7, FW Update Utility v1.19.17.6 and a failed foreign-firmware header substitution. https://integer13.wordpress.com/2026/01/27/ . OEM configuration/firmware download tool, not verified firmware compiler/SDK. Do not run MPTool against production box. Public SDK not located in this search. Need inspect legitimate OEM package and INI offline; do not claim tool supports exact board. JMicron public download index https://www.jmicron.com/download/index/3 .

Local bank comparison: header differs 8/1024 bytes, config 90/1024 incl CRC (86 payload), 0800–0FFF identical, Window1 44258/61440 differs, Window2 through code CRC identical (65532 bytes). Do not copy entire config bank to other bank or import donor board settings. MPTool configuration meanings not yet mapped. No vendor executable downloaded or run.
