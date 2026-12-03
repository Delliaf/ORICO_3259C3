# CLASSIC — two selected test-file integrity review

Existing legacy #5 / PR11, parent ad78ceb03eb473a886b1a44918e5e8ee42265645. Extends the previously tested single-file read-only helper to two explicitly selected existing files. Distinct test contents allow detection of swapped file associations. File labels A/B are not physical bay attestation. Capture rejects duplicate file identity and identical content; verify retains separate outcomes, gives mismatch precedence over unknown, and never reports overall match if identity separation is unknown. The CLI outputs JSON and exits 0 for capture/match, 1 for mismatch, 2 for inconclusive or malformed baseline. No discovery, controller commands, or writes to selected files. File reads can wake a disk and are not passive idle observation. Matching content does not prove physical durability, cache bypass, authenticated mapping, or release readiness. The operator must supply stable test files and a trusted baseline retained outside the tested storage. No new physical operation is authorized.

## Tests

Two source-only stages on persistent lab via orico-run --light classic, each executed twice in fresh temporary directories with identical parsed JSON summaries and TEST_EXIT_0. First: 13 targeted checks, including swapped contents, isolated corruption, missing file, same path, hardlink alias, duplicate baseline content and no release inference. Second: 8 subprocess CLI integration checks, including actual capture digests, read-only file verification, unchanged content/mtime, swapped/corrupt exit1 and missing/malformed exit2. The CLI test also accepts a UTF-8 BOM baseline, useful for host portability, but Windows was not executed. Exact sources and result blobs read back from GitHub. All actual test-file modifications were confined to temporary fixtures, no real disks or original firmware accessed.

Reproduction from current checkout:
    python3 research/recovery/classic/verify_two_test_files.py selftest
    python3 research/recovery/classic/test_two_test_files_cli.py

## Dependencies and disposition

Reviewed DIAG d4a344330646af5c93410cd92bcee07fe2e45046: early capture import, cross-stage comparison and event-window correlation; real Windows event evidence absent. EMU ba01f9b61600d0cea0a5a3139abcbb214f375a4d, GHIDRA 84d5c0d0c979eda5b180cf8f3262b3acaad2a9ff, W08 f6c50ad11434aaed4d3c19aa07167854bd828e05 unchanged from prior consumed checkpoints. No new evidence that resolves physical rail, full boot/reconnect or parking/persistence. Existing four formal F03/F05 blockers and modified export hold retained. No firmware/manifests, hardware, private transfer, ATL or hosted CI. This closes the bounded host utility extension, not Always On implementation. Further meaningful firmware qualification needs independent reviewed boot/policy evidence and separately authorized physical observations.
