# Phase 15A — межпроцедурный анализ Window 1

Baseline 105.1.0.7 SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`, PR #14 parent `6ff85c9f5c0c42cd7f42988e7d5e02d96c22521f`. Research only. No device I/O, no image writes, no new F IDs. The end goal is target C/ASM, not a host instruction interpreter.

## Correction of phase14 assumptions

Phase14 backward enumeration stops on some incoming edge kinds but not every literal indirect target or disconnected entry. It inlines straight helpers without accounting for return-address pushes into potentially aliased IRAM. PSW register-bank bit writes and implicit parity require special care. The previous 224/515/440 domains are conditional estimates, not global proofs. Preserve historical phase14 results.

`flow15.py` rebuilds edges from verified decoded instructions, seeds known vector, candidate indirect, registered and predecessor-free entries with TOP, joins forward states to a fixed point, propagates inputs across direct calls with IRAM/Rn havoc, summarizes only bounded straight normal-return callees (depth <=3, <=50 instructions per call, <=100 flattened operations), widens unknown calls, inline dispatch transitions and unsupported instructions. Tracks A/B/logical DPL/DPH/carry and selected RAM/Rn; invalidates all potential bank aliases and stack writes, conservatively forgets logical DPTR on writes to SFR86. Selected zero/carry conditions refined; other branches retained. MOVC uses bounded in-payload CODE offsets, unknown if outside. No physical alias/side effects, asynchronous IRQs, ROM or all dynamic targets modeled. CPU local registers assumed stable between instructions except specified effects; normal call/return paths assumed, no proof of stack integrity. Direct branch edges verified against the phase2 decoder and W1 payload hashes. No universal soundness or hardware completeness claim.

## Results

1179 former dynamic sites: 250 singleton, 587 bounded, 342 unresolved. Of the 440 phase14 unresolved: 24 singleton, 103 bounded, 313 still unresolved. 30 formerly bounded domains widened (29 become unrestricted); not regressions in correctness, but removal of overconfident constraints. 129 narrower, 1020 equal. All 4318 MOVX sites: 3369 singleton, 587 bounded, 362 unrestricted; 3119 of 3139 previous local literals singleton same address, 20 contained in unrestricted domains, no excluded previous literals. Domain product of two independently tracked bytes; correlations lost. 250/61 seed points, 20910/4219 propagated states, 143373/14160 worklist visits, 515/74 distinct straight callee summaries. Unpropagated sites TOP; no assumption that absence of a modeled path implies unreachable.

Examples b0 PC185A -> XDATA F7B1, PC1970 -> FC85; b1 PC14F1 -> FA09 under candidate model. These are new analysis-derived singletons, not tested physical addresses. Widened examples b0 PC2CAE and PC4384. Exact per-site bitmaps and prior comparison in owner-local `out/domains_LOCAL.csv`, `out/all_movx_LOCAL.csv`. No full instruction or proprietary binary listing in Git.

## Tests

Run from extracted complete archive root (Python 3):
```
python phase15/flow15.py . phase15/out
python phase15/test_flow15.py . /path/binaries_only.zip phase15/out
```
15 synthetic regressions (alternate entries, alias, stack/call/unknown barriers, selector, carry and CODE behavior), 65536 pointer increment cases, 4318 bitmap rows, 2048 selected original VM observations (same sites as phase14, not independent exhaustive coverage). All passed. Check baseline and IR hashes before analysis. No hardware commands. Preserve all error paths. Remaining: branchy/cyclic call summaries, stack/PSW-aware contexts, dynamic aliases, ROM/hardware mapping, full W2 source and target toolchain. W04/W05/W06/W08 independent gates remain.
