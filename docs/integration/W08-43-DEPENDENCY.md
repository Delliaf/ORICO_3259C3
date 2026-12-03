# TASK-17-009 — W08.43 scoped source-component readiness and missing contracts

Reservation [#7394749537](https://github.com/Delliaf/ORICO_3259C3/issues/17#issuecomment-7394749537); INT claim [#7394912116](https://github.com/Delliaf/ORICO_3259C3/issues/17#issuecomment-7394912116). Machine-readable [readiness matrix](W08-43-READINESS.json) is authoritative for exact pins, all eight modules and contract ownership. Historical [TASK-17-007](delta-17-007/HANDOFF.md) remains unchanged; no full inventory repetition.

## Verified documentary facts

W08.42 established an actual registered-profile source-to-image **historical** builder for seven existing modules and ten exact registered profiles, with separate bounded standalone No Auto Standby review. W08.43 compiled eight **distinct original-referenced W01 Phase24LM C source files** twice each under pinned SDCC4.5.0 model-small, to deterministic relocatable .rel and `w01_semantic_w2.lib`. Archive 74744 bytes, SHA256 `f3a2ed3401bd4a0018b0152dc57b98aaa10c008dde1e1bf7a05afa805660e85c`. W08 reports member inspection, duplicated source-compilation equality, strict unknown/duplicate export refusals, tampered/missing source refusals. INT independently fetched exact Git file metadata: **8/8 W01 blob pins match** W08 manifest, and checked reported internal export/import graph: no duplicate named exports, exactly eight declared unresolved symbols (four HAL/API and four SDCC runtime). These are not new compiler tests by INT.

W08.43 actual one-shot pipeline also builds seven historical modules, ten registered original-dependent profiles and separately reviews standalone No Auto Standby; **historical registered hashes unchanged**. New .lib is preserved as a builder input **but not linked into any SPI candidate**. No full Native W1/W2 build, qualified placement, ROM/HAL or final target ABI, firmware export, physical test or release.

| Source module | W01 bounded original-reference work | Current stage |
|---|---|---|
| `jm_w2_buffer_followup24.c` | [REPORT_24LM.md](https://github.com/Delliaf/ORICO_3259C3/blob/dcf78236961cbf23ae5e1b35f211e98ca766fcb3/research/boot/phase22/REPORT_24LM.md) | Git pinned, two deterministic .rel; **not linked/qualified** |
| `jm_w2_data_prepare24.c` | [REPORT_24LM.md](https://github.com/Delliaf/ORICO_3259C3/blob/dcf78236961cbf23ae5e1b35f211e98ca766fcb3/research/boot/phase22/REPORT_24LM.md) | Git pinned, two deterministic .rel; **not linked/qualified** |
| `jm_w2_foreground24.c` | [REPORT_24FG.md](https://github.com/Delliaf/ORICO_3259C3/blob/dcf78236961cbf23ae5e1b35f211e98ca766fcb3/research/boot/phase22/REPORT_24FG.md) | Git pinned, two deterministic .rel; **not linked/qualified** |
| `jm_w2_ingress24.c` | [REPORT_24D.md](https://github.com/Delliaf/ORICO_3259C3/blob/dcf78236961cbf23ae5e1b35f211e98ca766fcb3/research/boot/phase22/REPORT_24D.md) | Git pinned, two deterministic .rel; **not linked/qualified** |
| `jm_w2_inquiry24.c` | [REPORT_24D.md](https://github.com/Delliaf/ORICO_3259C3/blob/dcf78236961cbf23ae5e1b35f211e98ca766fcb3/research/boot/phase22/REPORT_24D.md) | Git pinned, two deterministic .rel; **not linked/qualified** |
| `jm_w2_queue_admission24.c` | [REPORT_24I.md](https://github.com/Delliaf/ORICO_3259C3/blob/dcf78236961cbf23ae5e1b35f211e98ca766fcb3/research/boot/phase22/REPORT_24I.md) | Git pinned, two deterministic .rel; **not linked/qualified** |
| `jm_w2_status24.c` | [REPORT_24FG.md](https://github.com/Delliaf/ORICO_3259C3/blob/dcf78236961cbf23ae5e1b35f211e98ca766fcb3/research/boot/phase22/REPORT_24FG.md) | Git pinned, two deterministic .rel; **not linked/qualified** |
| `jm_w2_status_wait24.c` | [REPORT_24H.md](https://github.com/Delliaf/ORICO_3259C3/blob/dcf78236961cbf23ae5e1b35f211e98ca766fcb3/research/boot/phase22/REPORT_24H.md) | Git pinned, two deterministic .rel; **not linked/qualified** |

**Source identity and semantic equivalence are different:** W01 generated-original C lift comparisons are bounded and share assumptions; W01 Phase24K's four actual simulator configurations tested *six* modules against synthetic memory/trace. 24L/M extend two modules with separate bounded lift tests. Neither constitutes an independent eight-module original-native equivalence proof nor a target image link.

## Missing integration contracts — exact ownership

| Contract | Present evidence | Missing before actual target adoption | Primary responsibility |
|---|---|---|---|
| HAL XDATA read/write and `_jm_xwrite_PARM_2` | Source uses declared imports | Original access effects, correct SDCC parameter ABI, MMIO/DPS/bank and error semantics | W01 + GHIDRA, then W08 implementation review |
| `_jm_cread` / ROM/CODE | Original bounded CODE reads and Ghidra structural model | Correct CODE reader, ROM contract, physical bank semantics and imported calling convention | W01 + GHIDRA |
| Four SDCC runtime externals | Pinned compiler and .rel graph | Actual library binding and final link-map reference resolution | W08 |
| W2 CODE/relocation and CODE-as-data | GHIDRA structural export and finite IRAM setter differentials | Verified free/occupied regions, indirect/IRQ paths, bank/ROM/start ownership and full affected CODE-data reads | GHIDRA + W08 |
| Calling convention, stack, IRAM/XRAM and IRQ | W01 24K synthetic joint and selected GHIDRA caller studies | Real caller/stack/bank and reentrancy/IRQ/ownership constraints for eight-body candidate | W01 + GHIDRA + W08 |
| Original command/transport and response settlement | W01 24N/O extends D228/673B to port-specific writes before D4B3; EMU actual native callback chain | Natural producer, real admission, DMA/USB/ATA external acknowledgment, generation/error settlement and connected independent candidate comparison | W01 + EMU |
| Actual target placement/link and candidate qualification | W08 one-shot historical build and relocatable library | Link/map/affected regressions without guessed addresses; subsequent independent review under formal gates | W08 owns builder; INT tracks evidence; AUDIT reviews exact promotion |

GHIDRA's **20 bounded independently validated original W2 software setter C bodies** are not the same eight W01 source modules; 53,689/54,544 classified instruction starts are *structural*, not target ABI or code-free-space certification. EMU's original callback-chain execution is genuine bounded native evidence, but no autonomous real W1/W2 ingress or execution of the compiled W08 eight-body library; normal reset+64-turn samples do not reach the selected synthetic producer sites. Reuse these results as cross-stream inputs, not blanket module qualification.

W01's 24N/O results are newer than W08.43's fixed eight-source snapshot. They refine D228/673B/67D8 control paths but the two new C candidates are **not** members of the eight-object W08 archive. Do not silently import them or rewrite W08 pins; an additional qualified source set is a separate later adoption.

## Readiness disposition

1. **Accepted for research documentation:** exact eight source Git identities, author-reported deterministic SDCC .rel archive, named export/import graph, original bounded W01 source comparisons, W08.42/.43 builder output separation, bounded GHIDRA/EMU studies.
2. **Ready to consume as research compiler input:** W08's exact relocatable archive, pending a real reviewed target mapping; no recompile of unchanged eight sources solely to re-count.
3. **Not accepted as target component or firmware:** HAL/ROM ABI bindings, global placement, actual integrated runtime, independent target-original comparison, host completion/owner lifecycle, physical behavior.
4. **Formal holds:** four existing F03/F05 blockers OPEN, original release/export, G0–G6 and EQ stage permission unchanged. Neither PR40 owner private-lab authorization nor ordinary publication changes target qualification or physical permissions.

## Review and LEAD action

Review of [PR40](https://github.com/Delliaf/ORICO_3259C3/pull/40#pullrequestreview-6180121432): nonblocking INT COMMENT on both documentation files against owner #7392718112, #7392958918 and #7393057288. Not an additional technical/physical authorization. Its older snapshot references are explicitly dated, ordinary LEAD freshness update only.

**Specific handoff:** LEAD routes only C01–C09 to existing role owners at their normal checkpoints; W01/GHIDRA provide *exact observed* hardware/HAL/ABI/CODE evidence where available, mark unresolved otherwise; EMU independently verifies a separately specified actual path; W08 links only against reviewed target contract and retains separation of historic registered profiles. No request to rerun already completed W08.43 compiler or W01/GHIDRA/EMU earlier bounded tests. No global waiting, no new ARCH escalation absent genuine architecture conflict. INT documentation is not permission to develop guessed trampolines, export, flash or deploy.

**INT tests:** eight source blob identity comparisons and export/import consistency against read source metadata PASS; new compile, native model, full Draft2020-12 and physical tests NOT RUN. All source/author test counts attributable to authors. Re-read all pins before target design; fixed source version and current role heads are separate.


## Post-acceptance maintenance (W08.44–47; not a new task)

LEAD [accepted TASK-17-009@2](https://github.com/Delliaf/ORICO_3259C3/issues/17#issuecomment-7395123589). This section is a *delta* to the fixed W08.43 eight-object baseline, not a retroactive change to its author tests. Machine-readable pinned facts: [W08-47-C03-MAINTENANCE.json](W08-47-C03-MAINTENANCE.json).

W08.46 separately double-compiled **three** W01 Phase24N/O/P sources into `w01_semantic_w2_24nop.lib`; 24LM eight-object archive remains byte-identical. W08.47 inspected **eleven** actual object/archive members, **19** distinct named definitions, and an unlinked sum of **8406 CSEG bytes, 50 DSEG bytes, 3 BSEG bits and 6 OSEG declared bytes**. These sums are not occupied final addresses, stack limits or proof of overlay/reentrancy safety. Both archives remain *unlinked* into target firmware; the 10 historical registered profiles are separate.

**C03 advanced, not closed.** W08 located all four direct SDCC runtime providers in pinned small-model `libsdcc.lib` and `libint.lib`, with member fingerprints and public names. Final linker selection, map/absolute symbol collisions, real ABI and IRQ/stack/overlay compatibility remain NOT RUN. C01/C02 HAL/ROM and C04/C05 CODE/IRAM/IRQ placement remain unbound; do not infer that identified provider entries make a target image linkable.

**Other scoped corrections:** DIAG.8t ties XDATA7058 bit4-high `0x54` to an *historical owner USB MMIO observation* (two non-atomic passes); synthetic `0x14` is still not an owner event, and actual producer, synchronized XDATA0002/software flag07, physical reconnect and timing remain unknown. GHIDRA original structural reviewed starts are now **53,799/54,544**, leaving **745**; this is not placement or code-data safety proof. DIAG/W06 EQ1 stock identity/recovery paper is not EQ1 admission and USB dump is not independently proven external-programmer restoration. CLASSIC RESULT-018 is a host observation reviewer, not physical evidence. Four formal F03/F05 blockers unchanged; no duplicate AUDIT or technical test requested.

PR40 and PR41 have been merged as documentation in `main`, not firmware permissions. Follow up only on precise material contract evidence at normal role checkpoints; no global wait, physical action, firmware export or source migration.
