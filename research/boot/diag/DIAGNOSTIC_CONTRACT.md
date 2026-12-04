# Diagnostic contract v1 — stock ORICO / JMS56x

Research-only. This is the owner-local offline profile for stock 105.1.0.7 and raw baseline SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. It is not approval for live commands, hardware testing, firmware changes or deployment. Separate image identities and per-build field maps are required for non-stock captures.

## UART evidence and open physical properties

| View | Original init | TH1 | Other observations |
|---|---|---|---|
| W1b0 | A7CA | EA, EC if XDATA FC03==60h | TMOD high nibble2, TL1 preserved |
| W1b1 | 269A | EC | same timer-mode pattern |
| W2 | A963, DD2C, DDCB | F2 initial/SS; F9 HS/FS branch | TMOD21, TL1=0 at init; XDATA7071=0 SS branch,2 HS/FS branch |
| MFG resources | ROM0/ROM1 resource offsets 30DB/3398 | F2 | resources are not proof of on-chip Mask ROM |

SCON=50h and PCON=80h at normal initialization, timer1 run bit set; W2 also sets TI. Under standard 8051 serial mode1 interpretation, 8 data bits, no parity, one stop bit, SMOD=1 and timer1 mode2 yield baud = f_timer_tick/[16*(256-TH1)]. Reload distances EA=22, EC=20, F2=14, F9=7. If timer clock unchanged F9 has twice F2 rate. Same-baud compensation requires tick ratio SS:HS/FS=2:1, and W1 EA:EC=22:20. Absolute timer tick, PLL source and peripheral divisors are unknown; 30MHz oscillator in product brief is NOT evidence of timer tick. No absolute baud is assigned. DIAG2F narrows two FC03 candidate write paths but does not prove producer. 7071 is mode-dependent, not a decoded PLL register. No UART receiver via direct SBUF read found in the covered instruction boundaries; six MFG resources had no relevant raw encoding candidate (DIAG2C). Unknown code/ROM and hardware paths remain. No interactive command console, step/halt, breakpoint or UART history through USB established.

W1 gate XDATA E7E4/D265: zero enables, nonzero suppresses; both zeroed by tested startup loop, subsequent writes not fully resolved. W1 numeric formats 1/2/4/8 upper-case hexadecimal digits, strings may insert CR after LF. W2 CE80 byte format two uppercase digits plus space; D6EF string with LFCR suffix, D8B3 without suffix. Do not assign semantics to dynamic numeric arguments without caller provenance. Existing local literal catalog: 765 direct transfers, 243 adjacent literal sites, 202 distinct strings; not complete runtime log coverage. W1 SFR99 writes then polls bit99 (SCON.TI), EA=0 during gated output; W2 polls SCON bit1 before writes and does not clear EA itself. No local timeout in tested transmit wait loops. W1 injected failure demonstrably prevents restoration of EA; physical cause of failure and watchdog outcome unknown. W2 final SBUF write can return before completion. Distinguish SFR byte 99 from bit address 99.

## Future passive UART capture (NOT authorized in this task)

1. Identify physical package, marking and board revision; compare correct manufacturer documentation and pin orientation. Official JMS561U QFN76 brief (https://www.jmicron.com/file/download/972/jms561u.pdf, p5) labels UAO GPIO1 pin1 and UAI GPIO0 pin3, TESTEN67. Separate JMS561 QFN64 datasheet is a lead with reversed direction labels; do not apply QFN76 assignments to QFN64 or to an unidentified board. Neither establishes target testpoint continuity or actual I/O voltage. FA0F/FA0E and FB00 writes in code are pad-configuration candidates only.
2. Before any authorized powered experiment, verify voltage domain, ground, pad identity, and receiver input tolerance/impedance, and isolate enclosure from important drives. No testing without explicit separate owner approval; first capture unloaded. Do not connect external VCC, UAI, TESTEN, SPI or RS232-level signal to target. If approved and verified, passive high-impedance receive only: target UAO to compatible receiver RX, shared ground. Leave adapter TX disconnected. Avoid assuming a powered USB-UART can be attached without checking its input and back-powering behavior.
3. Preserve raw timestamped digital transitions and measured sampling accuracy, voltage, board/package evidence, USB mode and phase (startup/steady state). For later candidate fitting, use preselected within-frame edge gaps, not idle intervals; uart_timing.py returns candidate set only. Verify polarity, bit spacing, full frames, stop bits and repeatable known messages independently for each mode before setting a baud. No output does not prove logger disabled or target dead.
4. Save captures owner-local; retain original bytes, capture hash, metadata, clock domain and uncertainty. Use uart_catalog.py on local binary capture with the matching build-specific catalog. Keep overlapping/ambiguous matches; do not assert caller or cause based on string alone. An absent log during USB loss is not evidence that UART failed; distinguish capture loss, no TX, gated logs and framing errors.

## USB and state safety gate

The original DF register read and Flash backup local paths, fixed context/identity/configuration and power/VPD responses have bounded firmware evidence (DIAG6A–6J). USB physical ingress/egress, Flash bytes, all scheduler paths, MMIO read side effects and safe read ranges remain unresolved. No UART-over-USB, arbitrary CODE/IRAM/SFR/Mask ROM read established. Host library names are not read-only guarantees. Live whitelist is empty, no raw CDB or arbitrary address UI, no automatic scanning, reset, retry/recovery, write, mode change or firmware operation. A host timeout does not guarantee controller exits an unbounded wait. Future live transport requires separately reviewed operation-specific read contract, identity/profile checks, bounded transfer, side-effect and concurrency review, error/sense/short-transfer handling, and explicit isolated owner approval. Do not authorize on the basis of model tests or metadata flags. No new device command implemented here.

## Offline usage and shared session schema

From the DIAG directory using Python 3 (standard library):
    python -m unittest -v test_diag_session test_uart_timing
    python diag_session.py EXAMPLE_SESSION.json --human
    python diag_session.py EXAMPLE_SESSION.json > report.json
    python uart_timing.py EXAMPLE_TIMING.json
Existing decoders (previous checkpoints):
    python uart_catalog.py catalog /path/phase16 /path/binaries_only.zip catalog_LOCAL.json
    python uart_catalog.py decode catalog_LOCAL.json capture_LOCAL.bin matches_LOCAL.json
    python diagnostic_decode.py vpd response_LOCAL.bin

All files above are offline input/output only. Never commit real capture files or local full catalogs. The examples contain synthetic placeholders, not actual identifiers.

orico.diag.v1 input: schema, baseline_sha256, snapshots[] (max32), events[] (max1000), window_ns. Each snapshot carries baseline_sha256, provenance in synthetic/emulator/passive/imported, clock in shared/uart/usb/sata/cpu/host, integer time_ns and uncertainty_ns, fields object keyed by stable names from diag_session.FIELDS, exact hex value of documented size. Missing fields are not assumed zero. Extra fields counted, names/values dropped from report. Data are explicitly caller-supplied and unverified. Preserve CPU logical view and address space; do not merge W1b0/W1b1/W2 or SFR and XDATA. Private serial, queue/command/response payload and saved context are withheld from exported decoded report. Values in other fields are not a general-purpose PII sanitizer; retain raw files privately and review reports before sharing.

Each event carries source in uart/usb/sata/cpu/host, provenance, same timing fields and kind from uart_wait/uart_tx/usb_wait/usb_response/usb_disconnect/sata_error/ata_completion/reset/power_transition/unknown. Unknown kinds normalized without raw label; event names are input observations, not proof of hardware cause. A common clock label is a caller assertion, not alignment. Use shared only after recording an explicit alignment procedure in private acquisition metadata. Distinct clocks or provenance never correlated. Candidate pair distance is max(0, abs(t1-t2)-u1-u2); compare to supplied window_ns. This is a possible temporal proximity, not ordering, direction or causality. Snapshots compared in supplied order, not asserted chronological, atomic or same physical device. Report retains provenance, unverified flags, per-field status, values when nonprivate and known, evidence and unresolved fields. No inference that a nonzero busy predicate is a hang without measured duration and actual execution context.

Suggested owner-local manifest outside v1 parser: image SHA256 and build ID, baseline/profile ID, board/package/voltage evidence, test fixture and approval ID, device identifiers privately retained, clock synchronization and uncertainty method, source tool/version, raw capture hashes, trace/capture loss indicators, test start/end, host I/O result and known fault injection. Next version should ingest native emulator/USB/ATA trace exports and UART match intervals with explicit PC/view, raw offset, event ID and time mapping. No fabricated timestamps for un-timestamped captures.

## Windows 11 architecture and developer integration

File import -> pure decoders -> typed field registry -> temporal correlation and snapshot comparison -> sanitized JSON/text -> future GUI. Current modules are transport-free, no admin/driver required for offline mode. Package/test on Windows later; no EXE or live mode in this checkpoint. Future transport interface remains blocked until above safety gate passes. Keep source of evidence separate from UI labels; preserve reported versus measured RPM/UNMAP/timer; root cause remains unknown absent independent validation. E4B-main-loop, Ghidra ABI and W05 preflight notes provide candidate state names, not hardware semantics. E8/A6/C4/C5 remain explicitly limited; no firmware or emulator implementation changes. Request independent UART fault-position and FC03/selector prefix replay from PR16/21 via existing issues, using private verified inputs and synthetic readiness, no reset or live commands. 


## 2026-12-03 amendment — owner visual board identification and CODE-as-data

Main hardware/BOARD-20261203.md at af824d57fcc004bfb7fdcfd5e55e2f842b1e840e records owner visual JMS561U marking, board PCBA-05-000-0456 and 30.000 crystal marking, likely FM25Q04A 512KiB NOR (part/voltage not verified). QFN76 documentation labels GPIO1/UAO pin1, GPIO0/UAI pin3, GPIO8/D1 PWR pin8, GPIO9/D0 PWR pin61, XOUT41/XIN42, RST#65, TESTEN67, VBUS_SENSE16; use labels as documentation only. No verified PCB routing, testpoint continuity, voltage, rail polarity or clock division. Earlier QFN64 variant comparison remains historical; do not use its reversed labels for this owner-reported JMS561U. Owner deferred photos and board tracing; physical capture, programmer and UART connections remain unauthorized. Neither the 30MHz reference nor DIAG2h 25,000,000 constant (DIAG2i clone-rate consumer) establishes baud.

DIAG6k records all 16 known direct AB1C call sites and ten known 59F7 readers, bounded local source witnesses. 03E1->03F8 preserves incoming pointer. Actual reachable CODE range, physical mappings and arbitrary USB CODE read remain unproven. W08.15 modified CODE data exposure blocker remains for Classic/Hybrid/Native, even though reported local source intervals do not intersect four helper extents. Do not mask changes or assume source completeness. No read whitelist expansion. Offline analysis only.

## 2026-12-03 amendment — offline selected USB Bench import and verification

Separate historical owner-approved trials 0.1.9, 0.2.0 and 0.2.1 from the empty general live whitelist. 0.2.1 previously returned two baseline-matching 512KiB images; 0.2.0 was invalid despite equal files. DIAG.7e/7f expose selected evidence import/compare and actual byte verifier (see REPORT_DIAG7F.md). The import is unverified caller data, not a fresh hardware measurement. Missing is unknown; no reset defaults, causal or simultaneous CPU-state inference. Only curated technical values are exported. Matching files do not establish independent acquisition, executing CODE, external programmer restore, or new live approval. These offline modes do not implement USB transport.
