# Extended regression evidence — 2026-12-02

ATL Sandbox temporal-dev-server, /workspace/orico-lab/ghidra-jms56x. Ghidra 12.2, JDK 25.0.5.1, Python 3.13.5. Command: `sh test_extended.sh /workspace/orico-lab/toolchains/ghidra_12.2_PUBLIC "$PWD/e0-pinned"`. Exit code 0.

```text
INSTALLED 8051:BE:16:JMS56x-W2-experimental
JMS56X_PASS checks=227
STOCK_8051_PASS
IMPORT_REGRESSION_PASS cases=9
PAGE_EVIDENCE_PASS cases=7
MOVX_HYPOTHESIS_INSTALLED 8051:BE:16:JMS56x-W2-pageA0-hypothesis
MOVX_HYPOTHESIS_PASS checks=12293
MOVX_HYPOTHESIS_INSTALLED 8051:BE:16:JMS56x-W2-page96-hypothesis
MOVX_HYPOTHESIS_PASS checks=12293
SPARSE_CONTEXT_REGRESSION_PASS cases=11
EXTENDED_REGRESSION_PASS
```

All eight extended source/test Git blob hashes match the files actually executed in ATL:
- `code_context.py`: `cc3091c1f8218e1f5e70b64bb1d25042320ed1f2`
- `SparseCode.java`: `1185c40f4c694360b1179c5e50b7a5de646cd93d`
- `page_hypothesis.py`: `c8652703844640d10a00ff5c8413b6b15365dbaa`
- `PageHypothesisTest.java`: `13ba025a78ddcb1296c3c64e98684ab59f54400f`
- `page_evidence.py`: `3264a880a2cced23ca30f1b0c9ca8741d03211eb`
- `test_page_evidence.py`: `6a1be5f8ea8a15cf6b7edf21e66e6d7d91574b27`
- `test_context.py`: `ddd3cba2684fbf4efd1b4767fb1cf430cbd46976`
- `test_extended.sh`: `6df9ab87e60668184d9ed4b10fa95f11397505ef`

Both profiles are synthetic hypotheses, not confirmed silicon behavior. Sparse map uses explicitly declared contexts, ROM bytes checked against supplied hashes, unresolved ROM uninitialized and non-executable. Original SPI and original Mask ROM absent; physical bank switching, actual MOVX page source, and hardware behavior NOT RUN / unresolved. No changes to firmware, live device, other workstreams or root coordination files. See EXTENDED.md for reproduction and rollback.