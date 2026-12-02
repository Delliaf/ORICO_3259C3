# Extended CODE/ROM and paged MOVX checkpoint — 2026-12-02

Research tooling only; not a silicon-validated architecture. Source dependencies W01 PR14 19dd2127c3690e1190c6ceb2d91250a35987278f, emulator PR16 68e7f66e12bf948431906601d06f33ab6fe70897 and prior PR21 2bce1a0689b2f281b53e6e4189f6e54b4ac64e7a. Baseline 105.1.0.7 SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Original input not accessible in this session; no proprietary bytes or hardware operations.

## Sparse CODE / ROM
Use code_context.py rather than the older full-window importer for a bounded CODE mapping. It verifies the pinned E0 parser, input identity, outer CRCs/inner checksums, explicitly selects bank/window, and defaults W2 to observed candidate extent 0..DF64 (57,189 bytes, consistent with E2b-CODE). The remaining tail is not ROM by inference. Default W1 extent is the verified decoded payload. Optional --code-base and --code-limit are explicit hypotheses, not silicon mapping. Separate projects and context hashes include bank, window, layout, language and segment hashes. No invented memory outside intervals.

Example (owner-local; keep output outside Git):
```sh
python3 code_context.py /owner-local/binaries_only.zip --emulator-root /path/to/e0-pin --ghidra "$G" --bank 0 --window 2 --profile jms56x-w2 --out /owner-local/new-context
```
Optional --rom-spec local JSON array of records: start (integer CPU address), length, source (provenance). An unresolved interval contains no file and no hash. Supplied ROM bytes require file (relative to specification directory or explicit local path) and sha256. Explicit lengths, nonoverlap and SHA-256 verified before output. SparseCode.java independently checks the bytes and creates uninitialized non-readable/non-executable blocks for unresolved ROM, read-only executable blocks for supplied bytes. Unmapped holes stay unmapped. No analysis by default. Import is successful only when script PASS and headless import success markers are present. No runtime bank selector or real ROM ABI has been established.

## Paged MOVX hypotheses
Default strict processor remains 8051:BE:16:JMS56x-W2-experimental; unresolved paged MOVX stops P-code execution. Generate opt-in variants:
```sh
python3 page_hypothesis.py "$G" --sfr 0xa0 --ack-hypothesis
python3 page_hypothesis.py "$G" --sfr 0x96 --ack-hypothesis
```
These are demonstration candidates, not an assertion that either SFR is the actual page source. They retain fixed-pair DPTR candidate semantics and replace four opaque paged MOVX ops with address (candidate SFR << 8) | Ri. Non-aliased SFR addresses only; known register aliases are rejected. In code_context.py use --profile jms56x-w2 --page-sfr 0xa0 --ack-page-hypothesis only with a previously installed hypothesis, recorded in manifest. Never select one silently. Other bank/paging/bitfield/alias functions not implemented. Existing default compiler ABI remains unvalidated.

page_evidence.py compares explicitly provided observation JSON (schema 1, spi_sha256, bank 0/1, window 2, candidate_sfrs array of integer addresses, observations array). Each row requires source, pc, opcode (E2/E3/F2/F3 as integer), ri_value, xdata_address and sfr_before object (SFR address keys e.g. "0xa0", values integer bytes). Tests all 256 fixed-page alternatives plus given SFRs; marks missing observations incomplete; reports uniqueness only within that family with both read/write and both Ri opcodes, at least two pages, one consistent candidate and no incomplete candidates. Does not collect hardware observations, assume measured provenance, or establish silicon truth. Owner-local original needed to trace sites 5A07/5A30; actual source of high byte remains unknown.

## Reproduce
Ghidra 12.2, JDK 25.0.5.1, Python 3.13.5, Debian 13/x86_64. E0 fixture checkout pinned efef63b5e3ddb0b6d5336c26baa075a906a6c629 (codec.py, spi.py, test_spi.py hashes checked). On fresh/idle lab, bootstrap-lab.sh restores base tools and strict profile; on running shared lab use --verify-only. Do not stop or restart another agent's sandbox. Extended suite:
```sh
sh test_extended.sh "$G" /path/to/pinned-e0-checkout
```
The command also restores both explicit demonstration profiles. Synthetic data only. Expected markers JMS56X_PASS checks=227, STOCK_8051_PASS, IMPORT_REGRESSION_PASS cases=9, PAGE_EVIDENCE_PASS cases=7, two MOVX_HYPOTHESIS_PASS checks=12293, SPARSE_CONTEXT_REGRESSION_PASS cases=11, EXTENDED_REGRESSION_PASS. No original-image execution, dynamic physical switching, real Mask ROM or hardware validation claimed. Keep all generated projects/ROM bytes outside Git. No firmware deployment. Rollback by not selecting candidate profile; delete only its generated files on a stopped/isolated Ghidra installation. Existing strict language and emulator branches remain untouched.
