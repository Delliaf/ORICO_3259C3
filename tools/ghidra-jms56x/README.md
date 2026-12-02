# Experimental JMS56x Window 2 Ghidra language

Research-only tooling for ORICO 3259C3 project 0565, version 105.1.0.7. Issue [#20](https://github.com/Delliaf/ORICO_3259C3/issues/20). Independent tooling branch; no firmware bytes, original images, generated listings, or device operations.

## Install / restore

Ghidra 12.2 official release, OpenJDK 25, Python 3.10+; tested Debian 13 x86_64. The bootstrap below is for a developer-profile Linux sandbox with apt permissions. It verifies the upstream ZIP SHA-256. For an existing installation use install.py directly (four exact upstream source hashes checked). Only new `jms56x_w2_experimental.*` files are generated in the existing 8051 languages directory; standard 8051 sources remain unchanged.

```sh
sh tools/ghidra-jms56x/bootstrap-ghidra.sh
G=/workspace/orico-lab/toolchains/ghidra_12.2_PUBLIC
python3 tools/ghidra-jms56x/install.py "$G"
sh tools/ghidra-jms56x/test.sh "$G"
```

Profile ID: `8051:BE:16:JMS56x-W2-experimental`. It is **opt-in for W2**, never select it by default for W1. In headless analysis use `-processor 8051:BE:16:JMS56x-W2-experimental -cspec default`. The latter is a generic placeholder ABI, not a recovered JMicron ABI. Each agent must use a separate Ghidra project directory. Keep heap bounded (`GHIDRA_HEADLESS_MAXMEM=768M` and `-max-cpu 1` for small cases). Do not run imports against another agent's project or commit generated outputs.

## Verified SPI intake

The importer uses the existing E0 codec and parser pinned at commit `efef63b5e3ddb0b6d5336c26baa075a906a6c629`; both source hashes are verified before executing them. Provide that checkout or an exact copy of the two files in emulator/memory. It requires a regular raw SPI file or the known ZIP layout, matching independent dumps/header for ZIP, SHA-256 and all ten outer CRCs and both inner checksums; baseline decoded hashes enforced for the original baseline. The optional expected hash is explicit for synthetic or separately identified same-layout input. Original is never overwritten.

```sh
python3 tools/ghidra-jms56x/import_spi.py /owner-local/binaries_only.zip \
  --emulator-root /path/to/pinned-e0-checkout --ghidra "$G" \
  --bank 0 --window 2 --profile jms56x-w2 \
  --out /owner-local/new-b0w2-project
```

Output must be a new private directory: window.bin, manifest.json, Ghidra project and local analysis.log. All derived bytes must stay outside Git. By default import only, no speculative auto-analysis; use `--analyze` explicitly when appropriate or `--prepare-only` for extraction without Ghidra. Window 1 uses standard 8051 and requires `--window 1 --profile standard`. All windows are imported as separate flat offset-zero CODE views; this is not a proven physical CODE map. No automatic inter-window aliasing or dynamic bank switch, no inferred ROM. Repeat with explicit bank 1 as needed. For reproducible synthetic import regression:
```sh
python3 tools/ghidra-jms56x/test_import.py "$G" /path/to/pinned-e0-checkout
```

## Model and evidence

Fixed-pair hypothesis from W01 Phase15, especially `research/boot/phase15/w2_cpu.h`, `abi_contract.csv` (AB00/AB1C) and `project/include/jmicron_sfr_sdcc.h` at commit `ef13b3b33b6c2e66b54626c4b31a0d10b224c133`. Compare emulator PR #16 E2a and E2b-CODE (live head at task start `02b49c81421a2c1f6adac3513d78da3d7ed57037`). See local candidate `profile.json`; this is not the coordinator-owned shared index, does not claim silicon verification, and defines no default reset.

SFR 82/83 and 84/85 are fixed low/high backing pairs; selector 86 equals 0 or 1. Six opcodes (90, A3, E0, F0, 93, 73) use the selected pointer; direct byte aliases remain fixed. Unsupported selector use emits opaque `jms_unknown_dps`; unknown reads/targets remain opaque, Ghidra EmulatorHelper stops on the unimplemented operation. Direct writes of invalid selector are retained in static state; unlike the stricter native emulator, this profile traps on selected-pointer use, not every direct write. Paged MOVX E2/E3/F2/F3 emits opaque read/write rather than guessing an address page. Opaque ops are **not** an executable hardware model. Generic upstream SFR derivative labels stripped in candidate pspec; inherited bit-space mapping, register bank behavior, flags, SP and other standard semantics are not newly validated. Do not equate Ghidra P-code with a hardware oracle.

## Verification checkpoint 2026-12-02

Base main 94af7033f4e7c4a4a05e7f4e1439631f050a8617. Baseline SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f (identity only; original input NOT RUN). Synthetic 192-byte CPU fixture SHA256 de78e4bb8e15f1c5d4c21d1d9147c220d664d5179e71082fd4bc786b405ff235. Synthetic SPI fixture SHA256 9f4ead752cc30d81b05de4725f46358d5c6bd8cc476f45eb41ab477cfc2985fd. Both generated locally by scripts; no binaries committed.

After the disposable ATL environment stopped, restored tools and Ghidra from verified download, reconstructed source from recorded commands and reran the committed-source suite. `sh test.sh "$G"` exit 0: SLEIGH compile PASS (upstream-style NOP/extension/unreferenced Rel16 warnings), JMS56X_PASS checks=227, STOCK_8051_PASS. Decompiler recovered distinct XDATA writes 0x1234=0x11 and 0x5678=0x22. Expected 28 opaque operation stops including invalid selectors and paged MOVX. `python3 test_import.py "$G" e0-pinned` exit 0: IMPORT_REGRESSION_PASS cases=9; four view preparations, real synthetic Ghidra project import, reject wrong SHA, bad CRC, mismatched ZIP and invalid W1 profile. Source remains immutable. No original-image analysis, complete ISA differential, hardware verification, release build or deployment.

## Next / rollback

Keep W01 and emulator ownership unchanged. Next: independently compare valid-domain P-code traces against the pinned native emulator (and standard ISA against uCsim), extend evidence-linked neutral labels and add explicit candidate bank/ROM maps only after provenance is verified. Request review through #17. Do not merge as a firmware release. Rollback: stop selecting the experimental language or remove only its own generated `jms56x_w2_experimental.*` files from a stopped Ghidra installation; stock files were not edited. Sandbox storage is disposable; this repository, not ATL, is source of truth.

## Upstream attribution

Ghidra by NSA, Apache-2.0, official tag [Ghidra_12.2_build](https://github.com/NationalSecurityAgency/ghidra/tree/Ghidra_12.2_build). Generator uses the installed upstream 8051 SLEIGH/processor/compiler files, pinned by SHA-256, with a local derivative; preserve upstream license and notices when redistributing generated files. No third-party ASMedia code imported, no upstream binaries or generated source copied into this repository.


## Original-image checkpoint (2026-12-02)
See [ORIGINAL_PHASE20_A.md](ORIGINAL_PHASE20_A.md) / [ORIGINAL_PHASE20_B.md](ORIGINAL_PHASE20_B.md) for verified original-image W1/W2 imports, new opt-in SP-corrected language profiles, Phase20 dispatch plan and annotations, and actual P-code execution of original Dual DPTR and SPI fragments. Use `bootstrap-isolated.sh` in a new private tool directory and `test_original.sh` with locally verified owner input (never public CI). New `code_context.py` profiles `jms56x-w1-sp` and `jms56x-w2-sp`; old profiles retained. No physical ABI, page source, bank mapping or ROM proof. No generated project databases or firmware bytes committed.


## Banked IRAM and ALU checkpoint
[ALIAS_ALU.md](ALIAS_ALU.md) documents new separate alias/ALU execution languages, original IRQ tests and native differential. Use install_alias_profiles.py / install_alu_profiles.py after isolated Ghidra setup. New Rn storage uses INTMEM[(PSW & 0x18)+n]; generic compiler spec remains a placeholder. test_alias_alu.sh requires pinned native core, optional verified owner-local original for IRQ. Do not select as a validated compiler ABI or physical hardware model.


## Bounded original helper ABI and decompiler export
[BOUNDED_ABI.md](BOUNDED_ABI.md) documents new separate `8051:BE:16:JMS56x-W2-b0-analysis` language and per-helper compiler conventions. Use `install_b0_analysis.py` after isolated setup; `test_bounded_abi.sh` verifies original W2 helper contracts with dynamic ALU and bounded bank0 profiles and exports local C, CFG, storage and raw/high memory access TSV. Only four verified bank0 helper bodies; not a whole-firmware analysis or universal ABI. Owner-local original and outputs must never be published. Dynamic ALU remains execution reference; use memory.tsv rather than assuming ordinary C pointers preserve address spaces.


## Original W2 P-code context propagation
[CONTEXT_FLOW.md](CONTEXT_FLOW.md) documents headless candidate CFG extraction, strict known-bit propagation and explicit conditional DPS/PSW context analysis. Run test_context_flow.sh with verified owner-local original and pinned E0/Phase20 data. Exported call-context and memory-site tables can be imported as conditional Ghidra comments using flow_annotation_plan.py / AnnotateFlowSites.java. These do not assert physical MMIO or universal ABI. Keep original images, generated TSVs and annotated Ghidra projects private. No full call-return summaries or complete indirect graph yet.


## Bounded call-return summaries
[RETURN_SUMMARIES.md](RETURN_SUMMARIES.md) describes opt-in leaf_returns.py and nested_returns.py, using prior verified raw P-code graphs to propagate state through bounded ordinary returns. Both Ghidra and the independently compiled native emulator validate predicted masks on original helper code. The normal-return, DPS0/1 and flat architectural assumptions remain explicit; unmodeled effects fall back to TOP. test_return_summaries.sh packages the component tests (combined wrapper not yet run). No universal ABI, recursive/loop summaries or physical hardware claims.


## W1 single-DPTR analysis
[W1_FLOW.md](W1_FLOW.md) documents separate bank-specific logical W1 candidate graph intake, P-code export, four-bank PSW context propagation and bounded return summaries. test_w1_flow.sh packages owner-local original extraction and Ghidra/native replay; combined wrapper not yet run. Both original W1 views independently verified; strict native SFR traps retained. Candidate graph smaller than W01 Phase13, no physical CODE/ROM/page proof. Do not mix W1 with the W2 dual-DPTR profile.


## W1 batch decompiler
[W1_BATCH.md](W1_BATCH.md) describes provenance-bound labels, conservative function partition, private headless C/call/memory export and independent structural verifier. 533 candidate W1 functions exported across both banks; default ABI unverified and shared tails/unresolved entries excluded. test_w1_batch.sh packages component commands; wrapper not yet run. W2 batch and physical MMIO/ABI remain open. Never commit generated original-derived C or projects.


## W2 batch decompiler and ABI variants
[W2_BATCH.md](W2_BATCH.md) describes 295 ordinary W2 candidate function exports, provenance-linked labels, structural verification and an index linking four separate bounded bank0 ABI variants. Both W2 views are byte-identical and counted once. test_w2_batch.sh packages component commands; wrapper not yet run. Cross-entry transfer inventory does not imply resolved tail calls. Default ABI remains unverified. Keep all generated original-derived C and databases private.


## Entry-scoped shared-tail decompilation
[SHARED_REGIONS.md](SHARED_REGIONS.md) documents overlapping W2 candidate regions, temporary per-entry Ghidra bodies, exact CFG verification and bounded retry of timed-out decompilation. No JMP-to-CALL conversion or exclusive ownership assigned. 110 additional candidate entry C exports; 405 total W2 entry variants including ordinary bodies. Default ABI still unverified, not global function count or semantic equivalence. test_shared_regions.sh packages individual successful runs; wrapper not yet run. Original-derived outputs stay owner-local.


## Conditional register contracts and carry-return ABI
[ABI_CONTRACTS.md](ABI_CONTRACTS.md) documents automatic bounded per-entry read-before-write and preservation masks, plus two verified original carry-return helpers. The local PSW-byte return override restores five otherwise missing call-to-branch dependencies; not a universal convention. Full test_abi_checkpoint.sh executed successfully on verified owner-local W2 and pinned native core. Generated original-derived C and tables remain private.


## Practical ABI registry and W08 integration
[PRACTICAL_ABI.md](PRACTICAL_ABI.md) documents a common opt-in loader of seven independently scoped ABI declarations, including C685 R7 return, and original caller replay on Ghidra and ABI14 native core. Exact plan hashes, separate dynamic/bank0 projects, explicit uncertainty; no global ABI. W08 fragment boundary audit preserves actual branch/fallthrough edges and rejects ordinary function interpretation for A178 and UNMAP spans. test_practical_abi.sh reproduces the checkpoint in a private environment; see report for exact qualification status. Do not commit generated original-derived outputs.


## W1 startup-call contracts
[W1_STARTUP_ABI.md](W1_STARTUP_ABI.md) documents exact original LCALL/RET state contracts for five W1b0 startup initializers and one explicitly entered root-only dispatcher turn. Native ABI15/Ghidra each768 scenarios, complete IRAM/selected register/14-cell XDATA and ordered bus traces equal; independent oracle and full wrapper PASS. No physical IRQ, universal ABI or full startup claim. test_w1_startup.sh reproduces private trace and contracts.json.


## W1 RAID fragment contracts
[RAID_CONTRACTS.md](RAID_CONTRACTS.md) documents original W1b0 descriptor caller 4330..4339 (7857) and transfer fragment 72C6..72FA, with bounded SFR/XDATA fixtures, stack and ordered-write oracle. 1152 Ghidra scenarios passed; 96 expected strict native SFR stops retained, not full native equivalence. test_raid_contracts.sh full run PASS. Generated traces and contracts stay private.


## CODE-as-data provenance audit
[CODE_DATA_PROVENANCE.md](CODE_DATA_PROVENANCE.md) and code_data_audit.py audit pinned W01 evidence against seven W05/W08 reserved interval profiles. 39 conditional finite MOVC origins, four unresolved dynamic sources, no finite intersection with existing reserved spans; no global reachability or release approval. Five input blobs verified, 15 local Python test groups PASS twice, deterministic catalog report. Optional raw Ghidra/context mode NOT RUN due exhausted ATL compute credit; pre-call domains not actual post-frame proof. Keep generated reports private.

### Cross-view CODE-as-data audit

See [CODE_DATA_CROSSVIEW.md](CODE_DATA_CROSSVIEW.md). Owner-local archive and SPI backup must match exact pinned SHA256. Use code_data_crossview.py for all logical views, optionally merge the hash-gated W2 catalog and audit schema2 manifests. Conditional ranges do not establish global safe replacement; unknown pointers, IRQ and physical mapping remain open. No original bytes or generated listings in Git.
