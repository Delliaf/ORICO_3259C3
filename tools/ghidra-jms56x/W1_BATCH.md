# W07 W1 batch function partition and decompilation — 2026-12-02

PR #21 / #20, parent 481a1117677d317df0d92186dfba849cdf8fa99e. Read main AGENTS 8bf6af52db5fbd6db86fe2fd512f356d37aad1de, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66, WORKSTREAMS ab2e756ad8f23440892f12a266def687b9cb636e, main README/STATUS/ROADMAP/findings/architecture/workflow. Live W01 A6e b3274898468abeb7d930ac4d724b321e19950512 and emulator E4B FINALIZER cbbffb4fae8e35783ef46ab7d142b235e6b4e78b reports/handoffs read. Scope tools/ghidra-jms56x only.

## Inputs and implementation

Reuse isolated /workspace/w07-w1-f3ba64e in active ATL orico-w07-ghidra, Ghidra 12.2, Temurin 25.0.5.1+2, Python 3.13.5. Prior verified original W1 payloads and exact raw P-code graphs from W1_FLOW.md. W1b0 44540 bytes SHA256 1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac; W1b1 10236 bytes dcbb5c96115da314c6f8b9cc217b667b3a3bc40b630dfef61c953a703bf52fac. No new image, uploads, package installation, sandbox restart or changes to sibling directories.

w1_function_plan.py partitions candidate graph by ordinary direct calls and selected evidence-linked entries; follows ordinary call continuation and direct branches/fallthrough, requires RET, rejects any unresolved site, cross-entry traversal, special continuation, nonordinary terminal, oversized body or overlap. Does not resolve shared tails, all actual entries or runtime reachability. Imports 18 original orphan function descriptions from hash-verified Phase13 orphan_functions.csv at pin 205f39661faeb761c238b75e47b43b8e4801e534; verifies individual original body digests. Adds 13 bounded software names from REPORT_22A6e.md blob ad49ab422885837246925b075e3caa4dbca6963f at W01 pin above, E4B_FINALIZER.md blob e60c08d8a3c4badc784400e0aef2b7e36fc06541 at emulator pin above, E4B_COMPLETION.md blob b0239c369bfb67774f4deb4a5c8b79dcd04674a8 at ec7a7e63477229ab1269054cfe20d07877579c3f. Report names manually selected based on bounded observed behavior, not hardware ABI. Exact source report hashes and address presence checked; no automated proof that names capture all semantics. Fragment names don't add new function roots; a fragment may already be a direct-call target. Labels for rejected candidates don't force functions. No shared symbol registry change.

W1BatchDecompile.java uses original W1 ALU profile with no auto-analysis, validates plan SHA and original CODE, decodes only listed spans, checks branch/fallthrough containment and ordinary terminals, creates nonoverlapping candidate bodies and labels with provenance comments. Exports private C per function, manifest (including failure/diagnostic and default ABI unverified), direct-call edges and raw LOAD/STORE space/width. Explicitly warns on every C file: not a compilable replacement firmware, default ABI unverified. C pointer syntax may conflate address spaces; read memory.tsv. Raw operations are not unique memory instruction sites and do not capture every direct varnode. No verified physical MMIO names or new .cspec. Verifies bytes unchanged after export. verify_w1_batch.py independently compares plan hash binding, manifest/C inventory and sizes, direct call edge multiset and raw memory operation multiset to local P-code graph; structural verification only, not C semantics or hardware ABI proof.

## Actual verified results

| Metric | W1b0 | W1b1 |
|---|---:|---:|
| Candidate functions | 447 | 86 |
| Body instructions | 5119 | 1773 |
| Rejected candidates | 165 | 36 |
| Provenance-linked labels | 20 | 11 |
| Named candidate functions | 15 | 11 |
| Completed C exports | 447 | 86 |
| Failed C exports | 0 | 0 |
| C characters (without warning prefix) | 163416 | 46701 |
| Direct call edges | 320 | 127 |
| Raw memory rows | 2872 | 936 |

Rejections b0 cross-entry161/no-ret2/special-continuation1/unresolved1; b1 cross-entry34/no-ret2. Plan SHA256 ecdcc61ed10f340d5774a65e30eb3c47dc8cf20cd3ab413c923071ffbdaa9b5d / 985b689a00498785d71b8916e34efdc85332b02454eaaf8a7eb6164ba10ee976. Actual logs contain both W1_BATCH_DECOMPILE_PASS markers and REPORT: Import succeeded, both W1_BATCH_VERIFY_PASS (bank=0 functions=447 C=447 labels=20 calls=320 memory=2872; bank=1 functions=86 C=86 labels=11 calls=127 memory=936). Separate verifier invocations exit0. Outer connector timed out during sequential headless run, recovered final evidence by reading both completed logs and validating local outputs; do not claim outer command exit0. Original CODE unchanged in both. Raw memory split b0 EXTMEM894/INTMEM1973/CODE5, b1 EXTMEM369/INTMEM564/CODE3. 533 candidates cover 6892 instructions, only 29.49% of the 23368 instructions in prior W1 candidate graph, not 100% of firmware or source reconstruction. No new execution/ABI validation or native/uCsim replay this checkpoint.

## Reproduce

Use prior W1_FLOW.md bootstrap and raw graph exports. Evidence directory includes orphan_functions.csv from Phase13 and three exact reports described above. Run:
    sh test_w1_batch.sh "$G" "$W1B0" "$W1B1" "$PCODE_B0" "$PCODE_B1" "$PINNED_EVIDENCE" "$NEW_PRIVATE_OUT"
Wrapper shell syntax/Python compilation checked, unified invocation NOT RUN. To retain local Ghidra project omit -deleteProject from actual headless command; no generated private database committed. All four source blobs match local Git hashes:
- w1_function_plan.py 55328ad546345bc47cac8b51b2d385c1053f2e02
- W1BatchDecompile.java 86440eee2dffe0390663680e21321d26fc53e648
- verify_w1_batch.py fbf1cd9def54995a146527a4ef0b19ed3a860852
- test_w1_batch.sh 634198ca2cc391b945775f32f697f002637a2855

Next: extend same partition/export to W2, including Phase15 bounded ABI and verified inline semantics; reconcile W1 shared tails and missing roots; model individual ABI/clobber/arguments and import SFR names with provenance. No physical mapping or hardware/firmware, resource, CI, other workstream or merge/release changes. Rollback by omitting new scripts or discarding private project.
