# Changelog

## Unreleased — 2026-12-01
- Initialized project and collaboration rules.
- Imported audit 0.1 documentation and selected generated evidence; original image remains outside Git.
- Established stable finding IDs F01–F08 and workstreams W01–W08.
- No firmware modification, flash operation or hardware test in this change.

## Audit 0.1 — 2026-12-01
- Verified two 512 KiB USB reads and 10 CRC fields (see archived audit).
- Static 8051 survey and synthetic fragment tests; confirmed local identity and UNMAP behaviors.
- Hardware recovery, boot selection, end-to-end write completion and durability remain unverified.

Use dated entries with ID, change, test evidence, limitations and PR link. Do not relabel an untested build as release.

### Repository tooling and task queue — 2026-12-01
- Imported original audit.py and test_fragments.py (Git blob hashes match archived scripts), baseline summary, CRC and fragment-test outputs.
- Added baseline hash verifier, synthetic decoder/VM smoke tests and offline GitHub Actions workflow.
- Created W01–W08 issues; linked in ROADMAP and STATUS. No active workers assigned.
- Original audit and fragment tests rerun locally, PASS. New CI result pending verification.
- No production image, flash operation or hardware test.

### Coordination — 2026-12-02 (#17)
- Updated status and workstream index from seven pinned research PRs; added owner-local artifact inventory and partial shared evidence indexes with provenance.
- Added structural offline checker and synchronization amendment; existing workstream paths, source branches, firmware and release gates unchanged.
- Prepared pinned integration snapshot plan; actual tree audit and test status recorded separately in #17. No target firmware, hardware action or deployment.

### Coordination follow-up — 2026-12-02 (#17)
- Added live read-only PR head comparison to existing CI job summary, tested synthetic report generation, strengthened tracked-path hygiene.
- Added integration-only synthetic cross-CRC/inner-checksum boundary checks, builder and emulator suites and host C compile. No new scheduled workflow, no write token, no raw artifacts or hardware access. Existing research branches remain untouched.

### Coordinator housekeeping — 2026-12-03 (#17)
- Independently replayed exact Git-blob-matched historical Python probes with original read-only baseline: PR9 1044+5376, PR12 900, PR13 measurements and three byte checks / ten rejected decoders. Python 3.13.5, all exit 0. Merged research-only PR9/12/13, preserving open technical issues.
- Closed completed reference intake #22/#24/#26 after verifying merged canonical docs and archive catalog. Updated current checkpoint inventory, root navigation and owner visual board note. Historical integration manifest and active research refs unchanged. No joint latest-head regression or physical test; no firmware/release approval.

### LEAD backlog disposition — 2026-12-03 (#17)
- ADR-0003 and reviewed PR36 accepted. INT intake and AUDIT follow-up delivered; 52 staged records, four formal scoped blockers retained. INFRA seven exact source-only modules compiled twice per its report.
- Updated operational pointers and two scoped follow-up reservations; no firmware or workflow changes, no device access, release approval or new LEAD technical tests. Full staging validator and machine/physical qualification remain outstanding.
