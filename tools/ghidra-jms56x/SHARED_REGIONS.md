# W07 entry-scoped shared-tail accuracy checkpoint — 2026-12-02

PR #21 / #20, parent 751793eec89d9965b1fa2347d98bef2b6c943da5. Read main AGENTS 8bf6af52db5fbd6db86fe2fd512f356d37aad1de, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66, WORKSTREAMS ab2e756ad8f23440892f12a266def687b9cb636e, README/STATUS/ROADMAP/findings/architecture/workflow. Live W01 DIAG6F 87f782d9e7f87f564d65609660410804dc377b16 (REPORT_DIAG6F.md blob 48f831a6c674b399c772c4be0352c4c98f6c99e3) and E4B DEFERRED ATA 919335b8b8745b40459f41add64ae379d68dc419 (report blob 47a9770cb6c6be27600c3509d1f1d63d5a7ccba6) read. No new physical semantics imported. Scope tools/ghidra-jms56x only.

## Accuracy problem and approach

An ordinary Ghidra function has exclusive body ownership. W2_BATCH.md rejected 106 cross-entry and 6 overlapping candidates rather than invent tail calls or assign shared code to an arbitrary owner. shared_regions.py now traverses each of those 112 candidate entries independently using exact raw CFG edges. Follow branch/fallthrough, ordinary direct CALL continuation only, never follow callee as a local body edge. Require every included node to have a graph path to ordinary RET (existential graph reachability, not termination or concrete reachability proof). Refuse unresolved, inline/special continuations, nonordinary terminal, missing call target, oversized regions. Preserve multiple owners of shared instructions and all raw edges; no physical CODE mapping or universal ABI asserted. Prior ordinary partition retained, no modifications to existing ordinary exports.

SharedRegionDecompile.java imports verified code/plan in a noanalysis project, decodes only listed spans, validates lengths and all local branch/fallthrough targets, refuses computed flow and any non-NONE FlowOverride. Only one temporary Ghidra Function body exists at a time; it includes the complete entry-specific shared region. Remove it and flush decompiler cache before next entry; function count must return to zero. This avoids global function ownership conflicts, but is not a fresh database for every entry; disassembly and labels may remain. Does not convert JMP to CALL or invent a return. Calls to other entries use unverified default ABI (no cross-entry prototype propagation). Each C file explicitly warns that its body overlaps and ABI is unverified. Separate actual CFG, call and raw memory-space/width exports. verify_shared_regions.py validates exact original hash and graph binding, individual instruction lengths/within-body nonoverlap, manifest and C inventory, call and raw LOAD/STORE multisets, and every exported actual CFG edge including type and target membership. This is a structural fidelity check, NOT a proof of high-level C semantics, compiler arguments, physical MMIO or all concrete execution paths. Shared regions are not globally distinct functions.

## Environment and inputs

Previous ATL directory missing after disposable reset. Restored in own /workspace/w07-accuracy-751793e inside running orico-w07-ghidra; no sibling directory changes or restart. Added missing system tools with apt-get --no-upgrade. Ghidra 12.2, Temurin 25.0.5.1+2 restored via pinned bootstrap; ALU profiles compiled. Original owner ZIP from archive pin 02e86fadfa8a4565642de6768beb4f3325f31f56 verified SHA256 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311, E0 parser pin efef63b5e3ddb0b6d5336c26baa075a906a6c629, Phase20 six CSVs pin 6a340aac9139de81f9c72957af0015ae91e7da89. Original logical W2 CODE SHA256 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54 rechecked. This checkpoint regenerates W2b0 graph only (prior both identical). First restore command outer timeout, then separate fresh graph command exit0:
    FLOW_PCODE_EXPORT_PASS visited=25590 bytes=48188 ops=299982 edges=28221 conflicts=0 unresolved=11
    REPORT: Import succeeded

## Verified results

Two independent planner runs exit0, full output directories identical (diff -r). Plan SHA256 4f92aa1d2978d10030106353983a85a65256094a2e329b14158839368fd9407e.
- Prior 295 ordinary bodies covering 11248 unique instructions.
- 110 of 112 cross-entry/overlap candidates accepted as entry-scoped regions, 8146 instruction memberships (not unique). Two refused due special-or-unresolved-call. 13 other original rejected entries not attempted (9 special,3 unresolved,1 no RET), total 15 of 420 still excluded from ordinary/shared region plans.
- 945 instructions have more than one candidate owner across ordinary/shared region set; union 17516 unique instructions, 6268 more than ordinary partition. Coverage 68.45% of 25590-node candidate graph, not reconstructed firmware percentage.
- Synthetic graph tests eight cases PASS twice: direct shared tail, overlapping nonentry suffix, CALL continuation, special barrier, unresolved, no RET, no path to RET and possible loop exit/nonordinary boundary (some tests have multiple assertions). Graph tests not instruction execution.
- Initial headless run (15 sec per entry) exit0: SHARED_REGION_DECOMPILE_PASS bank=0 functions=110 completed=109 failed=1 labels=0 instructions=8146 call_edges=436 memory_rows=5955 code_unchanged=true. Import succeeded. Independent verifier exit0: SHARED_REGION_VERIFY_PASS bank=0 functions=110 C=109 labels=0 calls=436 memory=5955 cfg=9024. Entry CPU 2B8D, 1887 instructions, timed out; no silent truncation or changed boundaries.
- Added optional 15..120 sec timeout (default15 unchanged). Exact same entry and spans retried with90, no other change. Retry actual exit0: SHARED_REGION_DECOMPILE_PASS bank=0 functions=1 completed=1 failed=0 labels=0 instructions=1887 call_edges=16 memory_rows=1104 code_unchanged=true. Import succeeded. SHARED_REGION_VERIFY_PASS bank=0 functions=1 C=1 labels=0 calls=16 memory=1104 cfg=2100. 110/110 completed across first and retry; retry counts are subset, not additive. No new semantic ABI or native/uCsim replay. All original CODE unchanged.
- 405/420 W2 candidate entries now have C variants (295 ordinary +110 shared), not 405 globally disjoint functions. Previous W1 ordinary exports unchanged. 17516 W2 unique body instructions; no claim that C accurately represents all effects.

## Reproduction

Restore pinned bootstrap, exact original and graph as CONTEXT_FLOW.md/W2_BATCH.md. With pinned Java home:
    sh test_shared_regions.sh "$G" "$W2_CODE" "$PCODE_TSV" "$NEW_PRIVATE_OUT"
Wrapper builds identical plans twice, headless structural verification, retries only failed entries at90, verifies final manifest coverage. Shell syntax and Python compilation checked, unified invocation NOT RUN. All individual actual component runs exited0. Timing of initial failure is environment-dependent. Preserve first/retry outputs separately; never combine counts by addition.

Source blobs verified against local ATL:
- shared_regions.py 149bb5faa2dbaded2ba33876cf0c6fd9376b885d
- SharedRegionDecompile.java 6e64c57cf81ef11ac08a905221e75ed75b5fb009 initial tested default15; bbb6e50c3c733f67155664f3868739e6c1d106f5 final tested retry90 (only timeout option changed).
- verify_shared_regions.py 9b6ab84f9ecd23a0a4ae95e57cd8201087dcb978
- test_shared_regions.py 814d0a83cf127cbdb6d539d639e671dc33c5a765
- test_shared_regions.sh da14b3c43cfa15d4c4b5a7277852ae493fe45bb6

Next: port entry-scoped representation to W1, improve individual ABI via raw input/clobber/return contracts and actual caller contexts, compare default inferred prototypes against verified helper models; import SFR/bit provenance, resolve special/indirect edges. This checkpoint improves control-flow representation, not universal ABI, parameter typing or C semantic equivalence. Prior inline/SPI ALU rerun remains open. No original/private generated C/P-code/DB committed; no hardware, firmware, other workstream, CI, resource branch, merge or release changes. Rollback by omitting new tools/discarding local projects.
