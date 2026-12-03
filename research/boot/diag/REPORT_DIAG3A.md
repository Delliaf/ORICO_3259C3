# DIAG.3a — original UART literal decoder and cross-stream bench contract

2026-12-02. Parent ed7a60036a569940313798da3c60988468d08999; PR14, Issue1, DIAG paths only. Main governance AGENTS 8bf6af52db5fbd6db86fe2fd512f356d37aad1de, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66, WORKSTREAMS ab2e756ad8f23440892f12a266def687b9cb636e read. Live heads PR16 fc689dda5c1cd5aed792ffe8a16d839095659054, PR21 39187c392ff4558fce9d82c0084bd84e12282a20, PR10 7450e7c537dc3e42f871596b815bb9f26c1a59bc, PR11 9be059bc7a63b98e575fbf14ecf0cbe4a57ebc10. Reviewed DIAG2C and recent issue 1/8/15/20 comments; no import of updated external stream implementations. DIAG.2d clock and physical pad analysis still open. No live operation, test mode, firmware modification, or new proprietary uploads.

## A — original-byte evidence

Verified owner-local Phase16 archive SHA256 1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998; embedded baseline ZIP SHA256 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311, raw 524288-byte SPI SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Both original SPI copies and header checked, both W1 CRC/roundtrip checked, W2 copies equal. Revalidated original instruction rows (W1 phase13 lossless IR, W2 phase15 assembly and phase16 orphans), 54,544 boundaries. Corrected format roots 8CFB,9AA1,209E included; no direct transfer to 8CFB/209E in accepted inventory, one to 9AA1. All direct long/short calls and jumps to known logger roots inventoried (765 transfer sites). This is not a full call graph or dynamic reachability.

Of 257 direct transfers to string roots, 243 have an adjacent literal R6:R7 pointer, accepted instruction boundaries, NUL-terminated printable string of bounded length and no known incoming direct branch to the middle or the transfer site. Counts W1b0 142, W1b1 86, W2 15, with 202 distinct literal strings globally. This conservative local recognition is not full reaching-definition or indirect-entry proof. The prior 249 raw candidates were not equally constrained. Numeric formatting/argument semantics, nonlocal pointers, computed calls and path predicates remain open.

## A — local offline decoder

uart_catalog.py generates a private machine-readable address/string catalog directly from verified original and Phase16 references. The decode subcommand matches captured binary UART bytes against literal patterns, normalizes CR, LF and opposite pairs while retaining original byte offset intervals, returns all matching candidate sites without selecting a unique caller, retains overlapping/prefix matches and hashes original capture. Default minimum five non-whitespace characters reduces incidental short matches, override supported. It does NOT decode electrical waveforms, determine baud, parse dynamic hex arguments, establish event causality or identify a firmware build from text. Original raw log must be retained locally; no text catalog or captured logs committed. Input baseline is exact stock firmware only; modified strings in other builds require a separately verified per-build catalog. No COM port opened.

Examples confirmed W1b0: 9A66 -> 971F (reset label), A93D -> 3DC5 (host power-off label), AA26 -> 3DB8 (host power-on label), 9FDB -> 3DE7 (device power-on label). Power-off label also has longer distinct variants; decoder deliberately reports overlapping prefix matches. No physical rail or reset conclusion from labels alone.

## Reproduction

From an isolated directory containing extracted Phase16 archive and verified original baseline ZIP, Python 3.13.5:

    python uart_catalog.py catalog /path/phase16 /path/binaries_only.zip catalog_LOCAL.json
    python test_uart_catalog.py /path/phase16 /path/binaries_only.zip > run1.json
    python test_uart_catalog.py /path/phase16 /path/binaries_only.zip > run2.json
    cmp run1.json run2.json
    python uart_catalog.py decode catalog_LOCAL.json capture_LOCAL.bin decoded_LOCAL.json

Two actual test runs exit 0 and byte-identical: 1,217 checks (243 x 4 newline representations with noise, 243 offset-range checks, two controls); inventory assertions additionally checked. Synthetic captures, not measured UART traces. Source SHA256 57e07b6863f1eee8c49d0844595be80624d03abd62a7b5ff9bed01cd7d4fd9c1; tests 3809527d24c96f2e46787e07fd9d2ee94840d8637dcf1e8c0e37e3ae125b4838; result 5513e3b2a2eefd6d65d73beffcba7000e803f4f450d01d0966f21018c31ae317; private catalog 704f593cce46cac76aa386ae185d3cbdf8f16a32a7584af38c1b150de1f339d8. Git blobs respectively 506b74078b128bd8535920e719939ac1b203f0b7, 9cf2752dafbd97517294b01bb26a991cad00f0d1, 3bd791c5ad2e4ef5d72eed40b37a3af8f4446418 verified against local git hash-object.

## B/C — common passive UART bench, proposed not executed

DIAG2C establishes documented JMS561U QFN76 UAO/UAI but actual package/board traces and signal voltage remain unknown. First identify chip marking, package, both PCB sides and likely test pads from unpowered photographs. Only after explicit separate owner approval and identification of ground and compatible IO voltage, observe controller TX with receiver-only equipment (GND + high-impedance RX; never supply adapter VCC, drive target UAI, assert TESTEN or connect RS232 levels). Initial bench unloaded, stock firmware, no production disks. Determine bit timing using a suitably sampled waveform or verified baud candidates; never assume a fixed 115200 baud. W2 speed may change during boot; capture timing or segment by known measured configuration. If no signal, distinguish inactive mux/unknown pad, electrical mismatch, missed boot interval and wrong baud before interpreting firmware. Existing logger can mask IRQs and wait without timeout; don't add its calls to hot paths.

A future shared bench run manifest should record firmware SHA256, branch/commit, exact test ID, fixture (empty/sacrificial), host tool/version, transport mode, measured UART configuration, capture start time and clock basis, raw log SHA256, observed host result and device events, and explicit unknown/NOT RUN fields. Keep raw logs private. Capture original control first and compare only against an independently approved candidate with same fixture. Never infer successful durable writes, actual parking or correct data from UART silence or power labels. Use host results and separately approved data-integrity checks as acceptance gates.

| Stream | Useful UART observation | Separate required evidence |
|---|---|---|
| W01/Ghidra | boot, reset, message origins, mode transitions | verified code/ABI and control flow |
| emulator | compare ordered events and register-derived snapshots | independent original CPU and timing/bus model |
| W02 | identity/initialization path | actual SCSI VPD/ATA identify and host media classification |
| W03 | candidate command/rejection paths if instrumented | isolated media bounds and correct command status |
| W04 | completion/reset events if instrumented | actual FLUSH/data integrity and error propagation |
| W05/Classic | idle/USB loss/recovery labels and order | actual disk parking, power and persistence |
| W08 | build identity and boot regression | build integrity, rollback and independent release gates |

No interactive UART debugger, breakpoint, arbitrary read/write or halt established. A future optional bounded nonblocking telemetry module is distinct from a debugger; requires proven memory/ABI, drop accounting, disabled equivalence, no IRQ-wide wait and preservation of error/parking/FLUSH paths. Do not patch Classic in this branch. No hardware authorization inferred from request to investigate feasibility.
