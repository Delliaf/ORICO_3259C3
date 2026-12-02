# W01 — MPTool and opaque Window 1 investigation, 2026-12-01

Baseline SHA-256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Issue #1, related #5 and #8. Read-only static analysis, no firmware modification or live device I/O.

## Owner policy: Always On

No intentional removal of disk rail power by firmware during idle, USB disconnect, host reset, SATA link reset, command timeout, or recovery. Manual shutdown only, with existing independent electrical/thermal protection retained. ATA spindle standby is separate; avoid automatic spindle stop for the NAS profile, subject to drive-internal behavior. If a failed port cannot recover without power cycling, stop it, return truthful failure and require manual intervention; keep healthy port powered. Finish only complete accepted writes where possible with supply available, preserve error status and do not replay stale commands across reconnect. Hardware reset pin defaults and VBUS dependency must be proven. No claim that firmware can overcome physical power loss. W05/W06 acceptance: monitor 5V/12V rails, both drive SMART power/reset counters, UASP/BOT recovery on isolated media, no unintended rail interruption or cross-port data corruption. No hardware experiments approved in this task.

## A — original dump measurements

Window1 spans [B+1000,B+FFFC) excluding CRC, B=0/20000. Two matching backups verified. Active span measured to last nonzero byte, includes any internal zero bytes; no claim it is exact encoded stream length.

| Metric | Bank0 | Bank1 |
|---|---:|---:|
| Last nonzero end relative to Window1 (exclusive) | AE00 (44544 B) | 2800 (10240 B) |
| Zero tail | 16892 | 51196 |
| Shannon entropy bits/byte | 7.995581 | 7.981747 |
| Duplicate aligned 8/16/32-byte blocks | 0/0/0 | 0/0/0 |

Same-position prefix matches: 17/32, 27/256, 90/4096, 170/10240. Related prefixes not consistent with treating both streams as independent uniform random bytes, but no unique cipher/codec conclusion. Standard zlib, raw DEFLATE, gzip, bzip2 and xz/LZMA auto decoders reject offset 0 in both active spans; bounded to 1 MiB output. Does not exclude proprietary format, compressed sub-blocks, scrambling, encryption, or headers. No recovered plaintext. Window2 already ordinary 8051 code; no need to decrypt that section.

## A/B — MPTool evidence and cross-version warning

xRetia/JMS56x documents JMMassProd v1.16.14.1, actual JMMassProd.ini blob 1900401fd4193a30730f01561774ea70c73a33a2 contains [JMEEPROM] StandbyTimer=0, TableType=3, JM539PWMode=0; [JMEXECUTE] separate EEPROM and firmware update options. Do not copy their INI (different ORICO 9528U3, identity and firmware paths). Timer effect not verified on 3259C3 and may differ from ATA spindle standby or rail power. Their firmware analysis blob e9ac347b0feb4b742d64cea84445c9ce9b905f95 describes 105.03.01.02 and claims XRAM351E/351F is timer. Our actual 105.1.0.7 contradicts directly transferring that interpretation: CPU 08ED–0900 loads XRAM3500, constructs 3A00+offset and stores high and low bytes at 351E/351F; 0C4D–0C58 increments this pointer with carry; 2160–2181 constructs 3A00+offset+4, saves pointer then writes 02 and 01 at addressed buffer. CPU to flash offsets +10000/+30000. These addresses are used as pointers in our build; cannot safely zero them as a timer. No assertion about different version's actual semantics. Related report of VBUS resume improvement from StandbyTimer=0 motivates real configuration mapping only.

Independent kalpakprod/jms561-uasp-trim documents reverse engineering JMMassProd 1.16.15.7: transfer of a 128 KiB release bank in blocks plus commit, firmware itself fills metadata. Their Window1 still opaque; no evidence tool decrypts it on host. They report bank-selection behavior only for Ugreen CM198. No transfer or flash operation performed. xRetia also reports embedded firmware extraction from several updater EXEs, but extraction is not decoding. These findings favor tracing host file read/transform vs unchanged transfer and then boot-ROM runtime semantics. Public SDK for exact target not found.

## Blockers / provenance

Public ZIP mirror download failed; USBDev tool page HTTP403. GitHub Contents base64 fetch of JMMassProd2_v1_16_14_1.exe blob 6854031874b224ac13a0f803d9dda4991695de94 returned empty, blob API failed UTF-8 decode. No EXE bytes obtained or executed; cannot claim inspection of PE imports, compression routines, crypto or transformation. Need original vendor package EXE/DLL/INI, analyze offline, extract strings/imports and compare load/output buffers; use isolated VM without physical USB access if runtime inspection needed. No proprietary executable committed.

Sources (related hardware, not proof for target):
- https://github.com/xRetia/JMS56x/blob/main/tools/JMMassProd/JMMassProd.ini
- https://github.com/xRetia/JMS56x/blob/main/analysis/JMS565_firmware_analysis_en.md
- https://github.com/xRetia/JMS56x/blob/main/firmware/README.md
- https://github.com/kalpakprod/jms561-uasp-trim/blob/main/docs/firmware-layout.md
- https://github.com/kalpakprod/jms561-uasp-trim/blob/main/docs/vendor-usb-protocol.md
- https://integer13.wordpress.com/2026/01/27/
- https://domotronic.fr/diy-cartes-microcontroleurs/maiwo-k25682-boitier-raid-de-usb-3-0-mise-a-jour/
- https://www.usbdev.ru/files/jmicron/jmmassprod/

## Validation and handoff

Python 3.13.5, standard library. Original ZIP verified. Run `python research/boot/window1_probe.py local/input/binaries_only.zip`. Local run exit 0: exact byte assertions and metrics reproduced, 10 decoder attempts rejected as above. No decrypted output, no hardware testing. W01 next: host utility static analysis when full archive available; determine Window1 codec, boot selection and actual config field mapping. W05 next: trace actual power controls and reset state transitions; owner Always On policy linked in issue #5. W08 incorporate as final integration acceptance, not speculative binary. Reservation released.