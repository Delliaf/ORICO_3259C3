# Recovery and unresolved mapping — 2026-12-02

GitHub is canonical; ATL disposable storage is a cache, not a backup. During the previous checkpoint ATL stopped and its packages/files were lost. All source and test scripts were restored and rerun. The full lab bootstrap (previously ATL object storage only) is now versioned alongside the Ghidra setup.

## Restore without modifying another agent's workspace

Use a fresh/idle ATL developer-profile Rust image (Debian 13 x86_64, Rust toolchain 1.91.1). Do not restart or stop a running shared environment. Retrieve this directory from branch research/W07-ghidra-jms56x, preferably pinning the desired Git commit. GitHub connector can transfer individual UTF-8 files if the sandbox has no GitHub credentials; do not copy credentials into it. Use a separate worktree/directory per agent.

```sh
cd tools/ghidra-jms56x
sh bootstrap-lab.sh
G=/workspace/orico-lab/toolchains/ghidra_12.2_PUBLIC
sh test.sh "$G"
python3 test_import.py "$G" /path/to/pinned-e0-checkout
```

The E0 parser/test dependency is pinned at efef63b5e3ddb0b6d5336c26baa075a906a6c629; only emulator/memory/codec.py, emulator/memory/spi.py and emulator/tests/test_spi.py needed for the importer suite. Hashes are verified by the importer and test. Read current main AGENTS.md and WORKSTREAMS.md before resuming other streams. Keep own active branch; do not replace it with an older snapshot. Run each stream's native tests from its current pinned checkout.

On a shared running sandbox use `sh bootstrap-lab.sh --verify-only` (no package updates, no language regeneration, no source changes). Actual exit 0 on 2026-12-02, ORICO_LAB_VERIFY_PASS, all tool versions present and four upstream SHA256 / generated language contents matched. Compiled SLA presence checked; behavioral verification is separate. Previous post-restart suite: 227 assertions, stock 8051 smoke, 9 importer cases PASS. Full new wrapper install path not rerun on shared sandbox; underlying package and Ghidra restore previously passed. Debian apt packages are not snapshot-locked; report versions after restoration. Ghidra release and Rust toolchain pinned, not a promise of bit-identical package environment.

Do not store original SPI/ROM, decoded listings, Ghidra project databases containing original bytes, private logs, or secrets in GitHub or public CI. Keep them owner-local with hashes and separate backups; repository stores reproducible source, tests, mapping hypotheses and sanitized evidence. See main ARTIFACTS.md. GitHub PR #21 remains draft and not merged; retain its branch and commit links.

## Next bounded research checkpoints (not hardware findings)

Source pins reviewed: W01 PR14 19dd2127c3690e1190c6ceb2d91250a35987278f (Phase17), emulator PR16 68e7f66e12bf948431906601d06f33ab6fe70897 (E3a), prior Ghidra PR21 da13adb6873d964a026b36d1311a3f89dc57491e. Existing task ownership unchanged.

1. Paged MOVX (@Ri). W01 Phase15B reports unresolved W2 sites CPU 0x5A07 and 0x5A30 and Phase15 ABI contracts identify the 0x59F7/0x5A10 typed-pointer helpers; FE pointer page source not proven. Standard 8051 variants often use P2 or another SFR to supply the high address byte, but JMicron may differ. Trace definitions, call context and aliases from owner-local reference, enumerate candidate sources, reject contradictory observations. Do not select P2 or zero by default. Keep opaque userops until a candidate is linked to evidence, then separately test both read/write and both Ri values with varied page/offset; only physical observation can validate hardware mapping. Unrelated 362 W1 unresolved MOVX domains are not the same as these two W2 instructions.
2. Physical CODE map. The SPI offsets of W2 copies (+0x10000, +0x30000) are known from the image layout; these do not identify runtime selection registers, bank switching or which addresses are mapped at reset. Trace W1-to-W2 handoff, bank-selector candidates, reset/IRQ entry and fetch boundaries. Model explicit candidate contexts, not a 19-bit linear CPU address. Native emulator E2b-CODE already supports sparse maps, identity and unknown ROM traps. Keep Ghidra separate projects until evidence supports a dynamic selector. Confirm with owner-local data and isolated hardware observations if needed.
3. Mask ROM. Identify exact chip/revision and unresolved ROM call sites with arguments, clobbers and observed outputs. A known return contract may be represented as an explicitly bounded model, not an actual ROM dump or unconditional success. Missing ROM code cannot be recovered exactly merely by disassembling SPI. Related JMS578 tooling exists (https://github.com/BertoldVdb/jms578flash), but it documents a destructive flash-erasing ROM extraction method on that model; not authorized here, not evidence of compatibility. Do not run it or use its ROM as JMS56x. Prefer documentary evidence or a separately approved read-only acquisition on an isolated device; physical operations remain W06/owner approval. Full ROM recovery not guaranteed.

Acceptance per mechanism: explicit evidence source, baseline/version, CPU address space + bank/window, tested hypothesis and negative cases, no unproved hardware semantics, review by W01/W07 and #17. New Ghidra logic belongs to #20; reconstruction and native emulator stay in their own branches. No new firmware image, flash operation or deployment.
