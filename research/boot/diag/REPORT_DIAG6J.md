# DIAG.6j — XDATA access evidence map and internal CODE-copy primitive

2026-12-02; PR14/Issue1; experiment pin 04ec7fcf73d2869143eae80a1c208f3429630955; publication parent d8788d7da687f4bff50b5bac16a09599aba61ca5. DIAG paths only. Main governance AGENTS 8bf6af52db5fbd6db86fe2fd512f356d37aad1de, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66, WORKSTREAMS ab2e756ad8f23440892f12a266def687b9cb636e consulted; DIAG6i and Phase22A6j handoffs read; publication Phase22 handoff 0fe58f778fa114daf85034fab55c13ce1c4f6bd5. Start PR16 73f82b2d3c0b863d5f3adf3727f60b8bb4c6e287, PR21 d55cc9330ecddef449ea4d6f844ad4e1c3e067bd, PR10 ff5a35f5efcd0e052394acf75b3a568b4dea43fa. No new parallel source implementation consumed. No hardware commands, device I/O, patch, or original data upload.

## A — per-view access evidence

Revalidate owner-local original SPI, W1 inner checks and codec roundtrip, W2 duplicate equality. Revalidate 54,544 instruction boundaries: W1b0 20,911, W1b1 4,270, W2 29,363. W1 instruction rows cross-check all original lossless bytes (including noncode rows and checksum); W2 Phase15 assembly re-decoded plus Phase16 orphan ranges. Preserve logical view names rather than assuming physical RAM aliases.

W1 reuses exact prior conditional DPTR product domains (SHA256 2a0e39cd67cfc09ae2671556e8cc9292741280bdcb7c9108ccbd22c5e06a9c1e), verifies coverage of all recovered DPTR MOVX instruction sites. 4,318 sites: b0 3,575 (2,712 singleton,552 bounded,311 unresolved); b1 743 (657 singleton,35 bounded,51 unresolved). For named ranges count potentially overlapping bounded/unresolved sites by domain membership, not new global dataflow or physical alias proof.

W2 new local linear-anchor survey covers all 6,005 recovered MOVX sites, including any @Ri encodings; track MOV DPTR,#imm and INC DPTR only, discard on gaps, known direct targets, prior switch/dispatch roots, immediate paired callback candidate entries, explicit DPTR/DPS operands, control flow and reserved instructions. 5,199 anchored sites (2,556 read,2,643 write; 936 distinct logical addresses); 806 unresolved. Rewalk 5,199 accepted intervals separately. This establishes conditional local provenance, not global fixed-point analysis or all-path certainty. Dynamic callbacks, interrupts, hardware mapping, unknown code entries and indirect data accesses remain open. No inference that an address with zero anchored writes is read-only or that no anchored references means unused.

| View | MOVX sites | Anchored reads | Anchored writes | Distinct anchored logical addresses |
|---|---:|---:|---:|---:|
| W1b0 | 3575 | 1525 | 1187 | 803 |
| W1b1 | 743 | 356 | 301 | 285 |
| W2 | 6005 | 2556 | 2643 | 936 |

Registry of 25 ranges links previously tested semantics to counts and evidence: management and UART flags, DF state and response length, saved context, configured identity, timer, provisioning and rotation report, queue cursor/slots, command/response staging, opaque configuration byte and transport/SPI registers. Includes private payload ranges as classification only, not values. For W2 possible_w1_sites is empty by design (no W2 domain analysis, NOT zero possible dynamic references). All live_allowed and physical_read_safe fields false (not established, not proof every read is unsafe); live whitelist remains empty. Address view, field lifetime, coherent capture, hardware alias and read-side effects require separate validation. Do not sweep MMIO, payload buffers or arbitrary device addresses.

## A — CODE-copy helper AB1C

Original W2 AB1C..AB38 uses MOVC from secondary DPTR and MOVX to primary DPTR; saves/restores EA, uses an 8-bit count (zero loops 256 times), ends selector86=0. Distinguish from AB00 XDATA-to-XDATA copy. 16 direct transfers in recovered W2 rows: 0082,0452,1F59,213B,228E,23DA,28EA,3B2C,69DD,69F3,6A06,6A1F,6A38,83F5,9D85,DAF6. Known examples include USB descriptor and VPD literal generation. None of these direct transfer sites lies in the local DF handler 0C69..0F93; does not exclude indirect or other command paths. Arbitrary host-selectable CODE read not established. IRAM/SFR/Mask ROM read access likewise unresolved.

8,192 original helper executions: four original CODE source regions, all 256 count bytes, two initial EA states, four register banks, starting DPS=1; source-address XDATA intentionally contains complement of CODE, separate synthetic ordinary destination. Assert exact ordered destination writes from original CODE, no XDATA source reads, unchanged synthetic source, restored EA, preserved SFR99 sentinel, DPS=0 and empty modeled stack. No raw CODE bytes retained in results. Explicit local entry, synthetic register banks and memory; no claim about physical memory mapping, ABI outside fragment, interrupt interleaving or actual USB access. Prior VM used unchanged.

## Reproduction and limits

Python 3.13.5. Owner-local Phase16 archive SHA256 1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998 rehashed; baseline ZIP 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311 and raw SPI 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f verified. Phase10 VM SHA256 814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e verified. 
    python diag6j.py /path/phase16 /path/binaries_only.zip run1_LOCAL.json
    python diag6j.py /path/phase16 /path/binaries_only.zip run2_LOCAL.json
    cmp run1_LOCAL.json run2_LOCAL.json

Two completed runs exit0, byte identical. 8,192 helper executions per run; 5,199 anchor interval rechecks and boundary/domain validation separate, not counted as CPU executions. Source SHA256 e8d6f2f60912b95db0a4b5d65bf9acfc9a517770db1bec4adadd99455c6506c8, Git blob bfd34b18e6714443fd72bf174f23169c0dc9b781; full local JSON SHA256 81c65f57b4b44f67e691c7a30a9d0fb31753d3a7716ab47054ccdf75dd46e0b7, local Git hash f8ba41b2df3df4975202a3548e893afe170aedca. Committed sanitized summary excludes complete site index; SHA256 285e9d5a44feb4ac023411eca52aaeddd81670b2596efe9fd494dc2e2d596494, blob ba4b6ffcf6117ae5d3e7697ef3bdc21a79128f19. Both uploaded blob IDs match locally computed Git hashes. Independent Ghidra/E4 replay NOT RUN; physical reads, safe live address map, complete management carrier, READ BUFFER alternatives, flash info, additional memory spaces and Windows executable NOT complete. Next prioritize actual management reply carrier and semantic ownership of RAM, then offline snapshot decoder with explicit provenance and redaction. No hardware approval or patch.
