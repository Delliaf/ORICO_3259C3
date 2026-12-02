# W07 practical ABI registry and W08 boundary review — 2026-12-02

PR #21 / Issue #20. Parent 86e50beb93ebb604255fdede18dda5c0f2caa5fd. Read main AGENTS 8bf6af52db5fbd6db86fe2fd512f356d37aad1de, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66, WORKSTREAMS ab2e756ad8f23440892f12a266def687b9cb636e, README/STATUS/ROADMAP/findings/architecture/workflow. Initial live W01 A6klm/DIAG6J aa8f7423c8566486f8233ba68e957fa4bf4ce8ee (Phase22 handoff 0fe58f778fa114daf85034fab55c13ce1c4f6bd5, DIAG6J report 4d35d84d002515583f0c332bc120b2880e310087), E4B MAIN LOOP 421105e38e4d206bfb615e1d39eadcce5cecbde0 (report e8a1d7a4615e8344eac265a1c8289a9a1197679e), W08.12 3405e260dc042aa964bd371df2e30280dba75a45. W08.2 and .3 handoffs 058782cc7fba7039000a9fa872165edace689c85 / 41a42fc23a1328eee528a89d9274abf8e5d03f7e. Requested next replacement candidate in #8 comment 7357775470. No new candidate response received at start; use existing qualified module targets, not a new patch request. Scope tools/ghidra-jms56x only.

## Environment and inputs

Own W07 sandbox stopped; tenant slot occupied by other work. Created only own isolated /workspace/w07-practical-86e50be in already-running orico-w01-phase21; no sibling directory changes, system installation or sandbox restart. Ghidra12.2, Temurin25.0.5.1+2, Python3.13.5, GCC15.2.0. Restored prior sources at parent, pinned E0 parser and Phase20 evidence as SHARED_REGIONS.md. Existing owner archive pin 02e86fadfa8a4565642de6768beb4f3325f31f56 verified ZIP SHA256 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311, original W2 CODE SHA256 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54, prior duplicate-bank evidence retained. Bootstrap and graph outer connector timed out; actual graph log recovered FLOW_PCODE_EXPORT_PASS visited25590 bytes48188 ops299982 edges28221 conflicts0 unresolved11, import success. Raw graph SHA256 cf9ba0ee531811ac3da975aa957f6ca482274682f1792e01ac57f5d5fdb31c2c. No raw image, generated C or full graph committed.

## Practical ABI registry

practical_abi.py generates private registry.json and two ABI plans from exact original instruction boundaries. Seven entries: previous four bounded bank0 Phase15 helper contracts (59F7,5A10,AB00,AB1C), two dynamic PSW-return helpers (CA3C,CAA2) from ABI_CONTRACTS.md, and new C685 bank0 R7-return declaration based on W08.3 plus original caller evidence. Conditional bank0 model retains explicit restrictions; no whole-firmware bank0 assumption. No explicit argument does not mean no state inputs. Void means no declared semantic result, not no side effects. Carry is PSW bit7, not entire PSW as boolean. Pointer types remain bytes/words as prior evidence, no unknown physical addresses assigned. The prior 41-leaf register mask contracts are retained and not promoted to formal C arguments; not recomputed this checkpoint.

PracticalABIExport.java is a common opt-in loader of the qualified plans in separate dynamic and bank0 fresh projects. Checks baseline, plan hash, allowed entries, exact decoded instruction spans, no unresolved/computed/call transfers in bounded bodies, local branches/ordinary RET, custom storage, high prototype argument count, high RETURN value presence, unchanged CODE. Exports private C, argument locations, raw/high memory operation spaces and widths. The first Java compile failed due to ReturnParameterImpl constructor signature; corrected to actual Ghidra12.2 API. Both corrected initial runs exit0:
- PRACTICAL_ABI_EXPORT_PASS profile=dynamic entries=2 code_unchanged=true. CA3C/CAA2 PSW:1, one high return each, 22 instructions each.
- PRACTICAL_ABI_EXPORT_PASS profile=b0 entries=5 code_unchanged=true. 59F7 ACC:1, four high returns/16 instructions; 5A10 void/23 instructions; AB00 void/16; AB1C void/17; C685 JM_R7:1, five high returns/22 instructions. Total 18 explicit parameters.
- verify_practical_abi.py exit0 PRACTICAL_ABI_VERIFY_PASS entries=7 params=18 event_returns=5 w08_spans=4. Exact signatures, argument locations, C warning, five C return constants and target extent hashes checked.

Final exporter adds independent allowlist of previously tested plan hashes (dynamic c4d117be47c909da0524b29de61fee8108c2b4d19887d2b35800465915f67c9b, b0 daf184db5cddcd8d2681da5cd2f2c76fd057dbc36c52688b4f34d0db5e207a44); a caller-supplied digest alone cannot qualify changed declarations. New code changes only that guard. Final dynamic rerun PASS; full wrapper timed out at connector and terminal status not yet recovered at report drafting. Do not equate prior component PASS with final wrapper PASS.

## A — original C685 caller contract

Exact original C685..C6AB hash 8d87487da0914832826a33ee9a19b442ebec207e21238a833f4598402236fe64; 39 bytes, 22 Ghidra-decoded instructions, five RETs. W08.3 reported 25 instructions; distinguish its historical counting convention, do not claim new instructions. Actual logical reads XDATA4B00..4B03 in sequence until first nonzero; R7=0..3 index or FF if all zero. Real sole incoming call in known graph CPU4500 LCALL C685, continuation4503 MOV DPTR,#4B08;4506 MOV A,R7;4507 MOVX @DPTR,A;4508 CJNE R7,#FF,+2, reaches450B if FF or450D otherwise. This is strong caller evidence for R7 as semantic result. ACC and selected DPTR are state effects, not guaranteed unchanged from entry; W08 replacement preserves original effects, not necessarily original input values. All claims conditional on modeled DPS/PSW and logical memory. No physical peripheral or IRQ meaning.

native_event_caller.c and EventCallerReplay.java independently execute original actual CALL+RET and consumer from4500 to450B/450D, 4 banks x2 selectors x16 zero/nonzero masks x4 patterns=512 cases per engine. Synthetic SP=A0, actual LCALL frame at IRAM A1/A2, explicit XDATA fixture, no real device. Native checks ordered reads and only write to4B08; 960 reads,512 writes. Both compare output tables including PC, steps, ACC/B/PSW/SP, both DPTR pairs, DPS, all 256 IRAM bytes and logical write result. Ghidra additionally checks the four input cells unchanged, native rejects any unexpected bus access. Actual native exit0 EVENT_CALLER_NATIVE_PASS cases=512 steps=6464 ordered_reads=960 writes=512; Ghidra EVENT_CALLER_GHIDRA_PASS cases=512 steps=6464 checks=141125, import success. cmp exit0, identical output SHA256 5fe1451cd69adab7c257a287f9dc113e81f559827e1062b297a13b859f209415. Full modeled architectural fields in this trace, not all physical SFR, full 64KiB XDATA, IRQ or timing equality. No SDCC/uCsim rerun by W07; prior W08.3 differential evidence retained.

Native core exact live E4B MAIN LOOP pin 421105e38e4d206bfb615e1d39eadcce5cecbde0, cpu.c c3dacdd0f22d0409a5d7cff911cb6175e08765da, cpu.h 961d4c44e363ec5762e5cdcbdf2c8f6d9d720b18, w1_cpu.h 6531553378c6b952ba20e4a86b016140fcd49eb8. Strict C11 GCC warnings; no new native engine modifications.

## A/B — W08 replacement boundaries (known graph only)

Audit exact original span hashes and every instruction byte, all known incoming/outgoing graph edges, explicit roots, terminals and unresolved sites; private machine-readable w08-boundaries.json. No interior incoming/root or unresolved site within these four spans in current known graph; this does NOT exclude unresolved indirect entries elsewhere or runtime IRQ entry, physical aliases, unseen roots, or prove safe replacement. Do not declare arbitrary fragment a function.

| W2 inclusive span | Instructions | Incoming | Outgoing | Ordinary whole function candidate |
|---|---:|---:|---:|---|
| A178..A1CC |42|8|12|no|
| C685..C6AB |22|1|0|yes|
| 308A..3167 |143|1|2|no|
| 30D4..3167 |95|4|1|no|

A178 includes six CALL and two JMP entries (31A7 and7F4C branches), exits A1CD retained CCAC call or A1D0 RET; not standalone body. Inputs R7/R5 and bit02 as W08.2, selector0 bounded qualification only. 308A has branch entry2FD6, exits31D4 and3168. Actual EXP05 replacement starts30D4, four incoming branches from retained prefix (30A0,30B3,30BF,30CF), original fallthrough3168. Cannot apply ordinary RET signature to the fragment. Original span digest 71fa24129669cd9fe561a9b2eebf78134bad7b2069228e907a4edb8209d12948. W08.12 added temporary stack byte still requires independent stack/IRQ budget and physical capacity/port proof. No claims of actual replacement validation from this static audit.

## Reproduce

Use prior pinned bootstrap-isolated.sh and raw graph reconstruction. With isolated JDK/home and exact E4B native core:
    sh test_practical_abi.sh "$G" "$W2_CODE" "$PCODE_TSV" "$PINNED_NATIVE_CORE" "$NEW_PRIVATE_OUT"
Wrapper includes original/core hash checks, profile install, repeated identical plans, both qualified exports, independent signature audit, negative mutated-plan gate, native/Ghidra caller replay and exact trace hash comparison. Shell syntax/Python compilation passed, repeated plans completed and diff accepted. Final dynamic allowlisted run completed PASS. Overall wrapper terminal marker and negative control not confirmed at report drafting because outer connector timed out in shared constrained sandbox. Separate pre-guard bank0 export, native and Ghidra replay and verifier passed as above. Treat final source qualification as partial until final wrapper completes. All six source blobs verified against local ATL:
- practical_abi.py 6ff9a4509fc0b5cd7bf74cff9ae279e2c80359c7
- PracticalABIExport.java 6bbe674e7c18a8396acdbc2a9894ba888e74e62b
- native_event_caller.c 45c726cb6caa41b0e51e21e2a68f842889a8b5e0
- EventCallerReplay.java ef850c8ab7c4bc125a0ea82825b101a2dc560fd6
- verify_practical_abi.py c0b76d3c5330d07cb231c0d580be2a11193898fe
- test_practical_abi.sh 62da804f2886dbc8f760839b71e353efb339f2a4

## Concurrent handoffs and next priorities

Read newly published W01 A6n/23A 8fafe8efbf671fbe7f85b4ef48dd1b6734138933 (report 5810a210194270e3f05d094c81fcebd58da88b60) and W08.13 e735fda3c852d148d35bf0e31c448bc1adb5b891 (report 895466987a1f55099ccab6a5431a7a01cb1fbe72) before publication. W08 now registered two C/ASM modules CA3C/CAA2 using previous W07 Carry ABI; direct 2130048 pairs and uCsim1040 each pass per W08, not independently rerun here, integrated terminal report pending in handoff. W01 target-oriented SDCC modules RAID ingress and startup compile unlinked; original adapter/ABI/stack/IRQ remain open. Next concrete W1 targets 7857/72C6, startup A6BC->93C3 and ten callees, callback ring93C3..93EB; not all are ordinary functions. Also compare full 54544 W01 classified instruction inventory against graph with owner-local exact rows, then extend register masks to nested/loop/W1 and import DIAG symbols with provenance. No additional universal ABI, multibyte return, W1 graph replay, full mask regeneration or hardware semantics claimed this checkpoint. No firmware, CI, resource branch, shared registry, sibling workstream or merge/release changes. Rollback by omitting opt-in analysis only.


### Verification update
After the report was drafted, both final allowlisted export runs completed with PASS (dynamic 2, bank0 5), followed by PRACTICAL_ABI_VERIFY_PASS entries=7 params=18 event_returns=5 w08_spans=4. Overall wrapper and negative-control terminal result not yet confirmed at this checkpoint. The original component execution results above are independently established.


### 2026-12-03 completed regression amendment
At the next checkpoint the final previous test_practical_abi.sh log was recovered with PRACTICAL_ABI_FULL_PASS, both allowed plans and verifier PASS, expected mutated-plan rejection, native/Ghidra caller replay and exact trace hash OK. This supersedes the pending terminal status above. No source changes to the practical ABI tools.
