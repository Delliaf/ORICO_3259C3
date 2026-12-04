# DIAG.7t — separate SCSI-call timing from enclosing host step

2026-12-03, DIAG legacy #1 / PR14; parent 83b082221fab75af2817378aff655d51558265d4. Third linked substep under LEAD #7388137920, after saved 7r and 7s. No live operation or changed scope.

## Actual owner-local evidence, new analysis of existing report (not repeat hardware run)

Exact 050 report SHA256 70361798da27754015e29ef161779f5937d7cc69a5375d283be7cbaa8ac0352f rehashed locally. Prior DIAG7p strict complete report verification retained. Exact delivered source archive 050 extracted locally; host scsi() starts duration_ms timer immediately before self.ctl and stops after it; ctl calls DeviceIoControl once and checks return length. Enclosing step elapsed_ms measures child(req) (subprocess launch, request handling, current enumeration/identity checks, address query, transport call, response decode and return). No explicit sleep/retry in this standard SCSI wrapper. Duration is host-measured synchronous call including driver and device stack; not internal firmware runtime or actual wire measurement. No inference of specific driver or controller timer.

New independent local Python extraction of the 51 reported calls, not run of new module against private report:
- 35 GOOD: median reported ioctl0.322 ms, median step207.267 ms, median difference206.974 ms, difference range159.584–273.064.
- 3 fast rejects (<1000 ms): median ioctl1.192 ms, median step189.960 ms, median difference188.768 ms.
- 13 slow rejects (>=1000 ms): ioctl median2001.576 ms, median step2183.511 ms, median difference182.159 ms, difference range155.124–247.208 ms.
- All 12 tested page-control1/2/3 requests for pages01/1C both widths ~2001–2002ms; current-page control0 fast in three groups, slow for width6/page01. All16 same reported 05/24/00. No causal inference from query order or page-control number.
- Total reported ioctl26035.359ms and enclosing child-step sum36475.925ms, excluding report writes/other host steps. This establishes that the two-second delay is within the reported synchronous call rather than solely in worker startup; difference is not exclusively startup. No transport trace, driver-vs-firmware attribution or exact internal code path proven.

## Implemented offline analysis

report_timing.py, workbench batch-timing mode for complete and scoped stopped050; strict earlier verifier, only accepted prefix; failed terminal timing omitted. Validate finite bounded elapsed and nested interval relationships with explicit 0.002ms rounding tolerance. Group GOOD, fast/slow expected rejection and per-width/page controls; 1000ms threshold is descriptive, not timeout diagnosis. No raw payloads or identifiers exported. Missing time fields cause this mode to reject rather than infer; existing other modes unchanged. Actual report extraction above is independent of new module, new module tested source-only on server, not with private data. No repeated original-dependent tests.

Actual Python3.12.3 persistent lab, `orico-run --heavy diag sh -c 'cd research/boot/diag && python3 -B -m unittest -v test_report_timing && python3 -B -m unittest discover -q -s . -p "test_*.py" && git hash-object report_timing.py test_report_timing.py orico_diagnostics.py'`: 4 new groups PASS, complete timing/partial exclusion/negative bounds/rounding and workbench integration; 75 collected,72 PASS,3 prior GUI/private UART SKIP. Exact source blobs report_timing.py 7f26d6fe908e1e8cac973bd1844c2030ea36885f; test_report_timing.py 4df5a540355ffccd514823a998e5dc755f481107; orico_diagnostics.py 1416a7e34b5d63c9c87f33cf8e9c9bd79efc98fe.

All three checkpoints are source-only or owner-local offline; no new Windows execution, physical operations, settings, firmware, private transfer, CI/ATL, or closure of formal gates. Actual interrupted report unavailable. W01 latest discovery and CLASSIC observation/reload conclusions are distinct conditional results, not independent DIAG firmware execution. Next: use validated evidence and independent trace if available to distinguish host stack/transport from firmware, no repeating rejected commands for timing alone. GUI/EXE and exact UART catalog qualification remain; physical cache, power and persistence remain unresolved.
