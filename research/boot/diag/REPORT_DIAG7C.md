# DIAG.7c — unified offline diagnostic workbench

2026-12-03; PR14/Issue1; input DIAG6l df1f14401b47e116b842fe54320a3e07b3e8fd16; publication parent 7539561f186ab1f39bea1f59968875652df27157. DIAG paths only. Main af824d57fcc004bfb7fdcfd5e55e2f842b1e840e unchanged, six governance/board documents reviewed in DIAG6k. Latest W01 Phase23E.1 handoff a01a3802a39dba9c7e3225e86e5cd850082a7b92, emulator 8bf12e77e56c54e555493c44c829572a8b6bd422 handoff 5deaf9388ea1b9cb36a6df4c0907306158ac9bbb, Ghidra 86bf70e6019388d5a821d055bfa9963be3306ea6 handoff af13fe8d5152737b9624db40f6c35fc183325dc0, W05 63950e1c9be64cf42cf509d1a61dba9f8207a1be and W08 f00db7d7b5f867e643b2862644b45535073d898e reviewed. New W01 confirms literal loop reads instruction bytes 5901..5903; Ghidra finite origins remain conditional, four unresolved MOVC sites; emulator exploratory BAE8/704A strict boundary remains partial. These do not qualify physical access or alter existing decoder semantics. No sibling path changes.

## Implementation

orico_diagnostics.py provides one file-only CLI and Tkinter workbench with five modes: session comparison/correlation, stock binary response decoding, conditional UART timing fit, pinned native probe trace import, UART capture import using the exact owner-local catalog and optional explicit timestamp spans. Existing decoder modules unchanged; restored local copies verified by Git blob:
- diagnostic_decode.py 9c8afca3c5428d582474abe588009215ae95a63e
- diag_session.py 21d97a925429360f9c53178d3bfda578e88a857b
- uart_timing.py dcf3f217164976a49feab04db35da5cd71f53a08
- trace_adapters.py 6b7db76815b28e725c77871579b93420683ae015
- uart_catalog.py 506b74078b128bd8535920e719939ac1b203f0b7

Wrapper schema orico.diag.offline.v1 contains mode, explicit blocked live transport, unestablished root cause, text summary and structured decoder output. Input regular-file and size checks, duplicate JSON key/nonfinite constant rejection, explicit file selection, no overwrite export, known identifier redaction inherited from existing decoders and additional suppression of arbitrary VPD C1 text. Rejects explicit UNC/device namespace paths and Windows reserved names in path components; not a security sandbox, not a guarantee against OS redirects, mounted/network filesystems, races or malicious input. No serial/USB/SCSI/network libraries, enumeration, commands, firmware writes, register scanning or recovery actions. No general PII guarantee; review derived data before sharing. Opaque bytes retained where existing decoder contracts specify. No inferred hardware causes. GUI uses Tkinter; window tested under Xvfb, not Windows.

## Run locally

From the DIAG directory with Python3 and Tkinter:
    python orico_diagnostics.py
    python orico_diagnostics.py session EXAMPLE_SESSION.json --format text
    python orico_diagnostics.py timing EXAMPLE_TIMING.json
    python orico_diagnostics.py response saved_response.bin --kind vpd
    python orico_diagnostics.py native saved_probe.json
    python orico_diagnostics.py uart saved_capture.bin --catalog catalog_LOCAL.json
Optional --spans for UART; --output path and --format json/text. Output must be a new file. Input filenames are examples, not bundled captures. The UART catalog must be regenerated owner-locally with uart_catalog.py and verified baseline inputs; its complete contents are not distributed. No device acquisition procedure is authorized by this UI.

## Verification

Python 3.13.5 / Tk 8.6, Linux local fallback. Owner-local catalog rebuilt from verified Phase16 archive/raw SPI, exact prior SHA256 704f593cce46cac76aa386ae185d3cbdf8f16a32a7584af38c1b150de1f339d8. Tests use synthetic inputs through the actual existing decoder code, not mocked decoders. Native input is a synthetic schema fixture; UART uses verified original-derived catalog and a synthetic capture. Two runs:
    ORICO_LOCAL_CATALOG=/path/catalog_LOCAL.json ORICO_GUI_TEST=1 xvfb-run -a python -m unittest -v test_offline_workbench
8/8 groups PASS both, no skips. Session redaction, response serial and arbitrary C1 text redaction, ambiguous timing, native wait observation, UART match and clock candidate, JSON/text export/no overwrite, bad inputs and live-mode rejection, GUI creation/event pump/destruction. CLI fixed_pair fixture succeeded, CLI live mode and existing output rejected with exit2. GUI interaction beyond creation not automated; no fresh native export, Windows execution, EXE, code signing, hardware or transport tests. Source SHA256 0ca5c5f17784534f614dae33098d735e6d18e307866ec417b23393f0196f2f6a blob a2dbf7c22f44bbfdb1b1f87d7f599b1f48ed6aa4; test SHA256 82b59a4a5d6798a7716d8786cf69555292726c24fd2113e469e85b6912e08d44 blob 50fb5cf3191345ce29633eedd066407472104fcd. Uploaded blobs match tested local files.

## Remaining objective limits and next bounded stage

Windows runtime and EXE packaging not available in this local Linux environment. Other streams report exhausted ATL credit, native qualification blocked; no attempt to use or restart their sandbox. Physical UART pin continuity/voltage/absolute baud and safe USB read contract cannot be established by this offline UI; owner deferred physical tests. Do not equate absence of live functionality with a transport implementation. Remaining offline work: management and sense/status response contracts, original W2 full scheduler/IRQ transport edges, actual reachable CODE data sources and shared status ownership. W01/Ghidra/emulator continue dependencies; do not duplicate large unrelated matrices. Next DIAG narrow priority: actual A03B/74FD sense-bearing status paths and link to decoder while preserving failure status/context, and real exported trace interoperability when available. Hardware approval remains absent; no safe whitelist expansion or claim of completion.
