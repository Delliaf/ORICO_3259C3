# Phase 12 — handoff / reproduction

PR #14 parent `51f745779764a78a755269dfb3c7228331e407e2`, W01 issue #1. See REPORT_PHASE12_RU.md and consolidated/CURRENT_PHASE12.md. Baseline SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`. Owner-local archive root:

```sh
PYTHONPATH=phase10:phase5/completion:phase5:phase4:phase3:phase2:research/tools python phase12/graph_closure.py /path/binaries_only.zip phase2/audit.py /new/empty/output
```
Repo root: prepend `research/boot/` to all phase paths, replace research/tools with research/boot, use `tools/audit.py` and script `research/boot/phase12/graph_closure.py`. Script imports only stdlib and previous analysis modules; no vendor executable run. Python 3.13.5. Check out/summary.json and tests.txt; repeat into a fresh dir and compare all CSV/JSON; only unittest timing can vary. Full graph/edge tables *_LOCAL.csv regenerate locally and stay out of Git. No firmware image changes or device I/O. Original Phase11 bulk runner is preserved; use `consolidated/reproduce_phase12.py` for all prior phases plus phase12. Preserve historical manifests; latest root manifest SHA256SUMS_PHASE12_UNIFIED.txt.

Fixed-point graph: b0 20783 instructions / 42195 bytes, b1 4014 / 8283; 63 new candidates across banks. All six inline switch call sites verified (1536 inputs). Remaining orphan-shaped 253/514 bytes, not forced into graph. E792 registration A87E and ABF1 via IRAM14:15; E7C9 gates E7C2 lifecycle and AD3A→9CB1. A6 direct writes B4 only at 6C74/147D, physical source unknown. 8/8 tests, 19278 checks; see report for explicit stubs and evidence levels.

Task release after publication verification. No merge or release authorization. Future investigation: actual indirect/context provenance and ROM/physical map, NVRAM consumers, W05 quiesce/reset/one-port isolation, W04 durable completion, W06 hardware validation. Do not claim this is a standalone firmware or that unknown registers are HDD rail controls.
