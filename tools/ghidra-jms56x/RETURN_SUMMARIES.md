# W07 bounded call-return summaries — 2026-12-02

PR #21 / Issue #20, parent 39187c392ff4558fce9d82c0084bd84e12282a20. Read main AGENTS 8bf6af52db5fbd6db86fe2fd512f356d37aad1de, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66, WORKSTREAMS ab2e756ad8f23440892f12a266def687b9cb636e, README/STATUS/ROADMAP/findings/architecture/workflow. Live W01 DIAG2C ed7a60036a569940313798da3c60988468d08999 and emulator E4B QUEUE fc689dda5c1cd5aed792ffe8a16d839095659054 handoffs read; native core pinned to the latter. No DIAG or queue hardware semantics imported. Scope tools/ghidra-jms56x only.

## Model and boundaries

leaf_returns.py builds bounded acyclic leaf regions from verified local raw P-code CFG, ordinary RET exits only, no nested calls, cycles, unknown transfer, external stores, unmodeled direct outputs, unsupported P-code or SP writes outside RET. Maximum 128 body instructions. Transfer joins explicit branches, reads immutable mapped CODE, models architectural IRAM/registers and treats external reads as unknown. Unknown userop on a possible P-code path => TOP continuation. Ordinary call stack effects use actual exported CALL P-code. For concrete caller SP, verify both frame bytes and SP at every possible RET before accepting transfer. For unknown SP, result explicitly conditional on normal return, NOT proof of intact frame or reachability; unknown IRAM writes can alias stack and invalidate facts. Return SP restoration is conditional on normal CALL/RET and no other SP writes. No universal preservation/ABI claim. Report lists structural register may-write locations (including stack mechanism), not net clobbers. Unknown hardware/IRQ side effects outside flat architectural model are not modeled.

nested_returns.py extends same policy to direct ordinary calls with complete two-edge call/continuation shape, actual P-code CALL target check, acyclic call graph and body, max depth 4 and expanded worst-case instruction budget 240. Rejected callee rejects containing region. Nested frame effects modeled; normal return is conditional. No recursion, arbitrary computed dispatch, loops, external writes, or universal calling convention. Existing strict and DPS/PSW context analyses unchanged; these are separate opt-in analyses. At unsupported continuations retain prior TOP behavior. Neither analysis claims a complete function graph, proves all returns, changes .cspec, or marks hardware MMIO as safe.

## Original input / environment

Existing own ATL orico-w07-ghidra, /workspace/orico-w07-abi. Ghidra 12.2, Temurin 25.0.5.1+2, Python 3.13.5, GCC Debian 14.2.0. Reused previous CONTEXT_FLOW.md verified original extraction and raw P-code graph from both W2 SPI banks; code SHA256 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54, logical span 0..DF64. Native replay explicitly rechecks both logical CODE SHA256 values. Prior owner ZIP and E0 raw baseline verification documented in CONTEXT_FLOW.md / ORIGINAL_PHASE20_B.md. No raw image, generated P-code, vector rows or private projects committed. No system package changes, no other worktree or sandbox restart. ATL stopped independently before final wrapper dispatch, disposable files may be lost.

## Actual verified results

Per identical original W2 view:
| Metric | Leaf only | Nested |
|---|---:|---:|
| Direct call targets | 420 | 420 |
| Structurally accepted targets | 43 | 44 |
| Eligible call sites | 114 | 115 |
| Sites with at least one accepted transfer | 101 | 102 |
| Eligible contexts | 912 | 920 |
| Applied contexts | 808 | 816 |
| Fallback contexts | 104 | 104 |
| Sites with known post-return A/DPTR/Rn | 42 | 42 |
| Contexts with exact A | 32 | 32 |
| Contexts with exact selected DPTR | 248 | 248 |

Nested includes one additional nonleaf target; actual max depth 2, max expanded region size 51. Counts conditional on DPS0/1 and all four PSW register banks in candidate CFG. Both modes have 204104 instruction contexts and 247680 worklist updates. All outputs byte-identical across original views. The 42 sites include preserved values, not necessarily semantic return values.

XDATA groups relative to previous context-v2: 4869 same, 1 multiple and 330 partial unchanged; six formerly unknown now partial, 90 remain unknown. At CPU 349C/34ED/3506 candidate XDATA35E3, 6B22 candidate 4C71, 8AEC/8AFC candidate 35DF, in some contexts only. Final 5296 groups = 4869 same + 336 partial + 1 multiple + 90 unknown. No new unconditional addresses or hardware register meanings. Do not compare this grouped count to raw P-code operation counts.

leaf_return_vectors.py creates concrete synthetic seed fixtures and abstract output masks, using all 4 PSW banks, both DPS values, four seeds. Frame SP A2, original return sentinel DF65, all 256 IRAM bytes initialized. Unknown external reads and unmodeled SFR inputs remain TOP, not seeded constants in abstract analysis. Ghidra execution and native replay supply identical synthetic XDATA read formula; native denies all XDATA writes. 112 leaf / 136 nested candidate cases per view rejected at abstract stage, NOT run or counted as passing. Actual Ghidra replay:
- Leaf: 1264 accepted cases, 41 targets, 336229 assertions, 6632 original steps per view; both views PASS and output/vector files identical. Vectors SHA256 b3a71253ff273dea4109d4d83d6e79f731a1dcb076c68b4f7246386781ff421f.
- Nested: 1272 cases, 42 targets, 338357 assertions, 6724 original steps per view, both PASS; vector SHA256 63647947e7ed3a5ff37e9da7b29cd814aa0488ffe1defd111576fa4ce66398ed. Concrete execution checks actual RET to sentinel, all seven register locations and 256 IRAM masks. Nested repeats most leaf cases; counts not independent unique cases.

Native independent replay at exact E4B QUEUE pin fc689dda5c1cd5aed792ffe8a16d839095659054: downloaded and verified cpu.c blob 8dc268fc2a5c853750e9e5de985917524183c73a, cpu.h a0d03050ea4bd63bd9ab0afe9a46ecea8a2702ca, w1_cpu.h 6531553378c6b952ba20e4a86b016140fcd49eb8. GCC -std=c11 -O2 -Wall -Wextra -Werror -pedantic. Strict experimental dual-DPTR profile; IE opt-in and all additional SFR service permissions disabled, no real device access. Native synthetic XDATA read formula identical, all writes denied. Both original W2 views:
    NATIVE_RETURN_MASK_PASS cases=1272 targets=42 checks=334536 steps=6724 strict_sfr_traps=0 total=1272
    NATIVE_BOTH_RETURN_PASS
Exit0 and native reports byte-identical. Both Ghidra and native satisfy abstract masks, NOT proof all unknown bits or entire state equal. No uCsim or full CPU/emulator regression rerun in this checkpoint.

Real Ghidra synthetic fixture exported 42 candidate instructions, 89 bytes, 388 ops, 43 edges, one unresolved indirect, zero conflict. test_return_flow.py passed 38 checks: nested return, register preservation, stack residue, merged alternate RET values, rejected recursion/cycle/external store/SP write/unknown output/indirect, invalid DPS userop fallback, corrupt known frame fallback and global caller propagation vs old leaf barrier. All individual commands exited 0 with markers and headless import success. Source for both original analyses and native replay verified against actual ATL Git blob hashes.

## Reproduction and source identities

Restore isolated Ghidra from bootstrap-isolated.sh; regenerate verified raw original W2 CODE and both raw P-code exports via test_context_flow.sh and exact E0/Phase20 pins in CONTEXT_FLOW.md. Use pinned native core above. New wrapper:
    sh test_return_summaries.sh "$G" "$W2B0" "$W2B1" "$PCODE_B0" "$PCODE_B1" "$PINNED_NATIVE_CORE" "$NEW_PRIVATE_OUT"
Wrapper packages actual successful component commands but combined invocation NOT RUN: sandbox stopped before dispatch. Syntax check inside same failed dispatch also NOT RUN. Do not claim RETURN_SUMMARIES_FULL_PASS. Previous individual results retained. Wrapper verifies CODE, identical raw exports, native source blobs, compiler output, PASS markers and repeated output identity. Use only locally generated matching P-code graphs, never arbitrary untrusted TSV.

Verified actual tested source blobs:
- leaf_returns.py 6f1001db57305ce0c4ee7994f9c42498959b794c
- nested_returns.py 32766f0f39a2c45afb40ca0612053d09db8361ad
- leaf_return_vectors.py a8b0edf6633f4712616c67eac656e5d01a0cd564
- LeafReturnReplay.java d378b1ae3b5ee6e3e12f8a4c0afa88cd007702c3
- native_return_replay.c 3fee79e7ce14d08d6c51b3a820ac3b5d9757112f

GitHub blobs (fixture executed successfully, separate local hash not obtained before ATL stop; wrapper saved but not run):
- test_return_flow.py 9e2bfed272dbaf466023ab0623efe5074032d6fd
- test_return_summaries.sh 5f91651b515818f5b5961fde90f6b4ed17a43b48

## Next

Expand bounded summaries for loops and explicitly modeled IRAM/ordinary memory writes only where semantics proven; candidate external writes are major barrier (do not assume generic hardware behavior). Add function-specific preservation/return contracts, caller-sensitive stack analysis and verified remaining indirect targets; transfer to W1 and DIAG labels with provenance. Prior ALU inline/SPI rerun still open. Keep original ABI/physical banks/ROM/page/MMIO/IRQ/full boot unresolved. No firmware/hardware, other workstream or CI changes, no merge/release approval. Roll back by not selecting new analysis scripts. No generated private artifact in Git.
