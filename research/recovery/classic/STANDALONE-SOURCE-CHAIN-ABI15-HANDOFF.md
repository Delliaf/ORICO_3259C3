# CLASSIC — exact No Auto Standby source-produced callback reaches F07, native ABI15

2026-12-04; existing #5 / PR11. **RESULT-CLASSIC-LEGACY5-019**, new bounded firmware-execution evidence, not a release or EQ admission. Direct successor to 017; consumes EMU's exact original W2 `7702/DADF/C746` chain at EMU PR16 HEAD `ef74883c9febd9d6a8fac320f840cd75593b11ab`. Does not rerun 015–017 matrices.

## Original and candidate identity

- Original owner archived 105.1.0.7 SPI: 524288 B; SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`. Two copies inside pinned ZIP SHA256 `81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311` compare byte-identical with valid ZIP CRC. This ZIP was read in role-local private scratch, not exported.
- Exact independent historical No Auto Standby manifest `no-auto-standby.json`, blob `386350aab17bc977dacf5e2abd23368581cda1ca`, produces candidate SHA256 `03dc56137b38034441e782400dd397e8341d7fa7f3ac0fe050fec2119c717d39`. In-memory builder reports **38 changed bytes** (6 W2 payload + 32 metadata), preserved configuration and allowed ranges.
- W2 original CODE CPU `0x6A99` in BOTH logical banks: `20 1A 03` (conditional branch on runtime bit). Candidate: `02 6B 37` (LJMP CPU 0x6B37). This change is the entire behavior under test; no new candidate, instrumentation or generated binary was exported.

## New actual source-produced path

CLASSIC's new `qualify_standalone_source_chain.py` executes stock and candidate **native CPU** from an explicitly selected original `7702` entry. Original `DADF` instructions really write XDATA `0x7E20=0x5A` and install the `C746` callback pair in IRAM `0x68/0x69`; no fixture injection of that pair. The original `714E` clears software bit72 under an explicit **synthetic XDATA000F status=1**, leading through the original computed dispatcher/handlers `C746 -> D2DB -> BB21 -> 6A76`. Original `DE40` produces nested `DF58` return, letting the same CPU execute the third callback through `6A83` to **actual F07 PC 0x6A99** and then to 0x6B37, 0x6B43 and dispatcher return `0x7CDD`.

Important boundary: **7702 entry and 7CCF dispatcher turns are manually admitted**. XDATA000F bit0 and the trigger/IRQ provenance are model inputs, not hardware-attested event sources; UART TI is explicitly modeled at the original DCD9 site. XDATA access is site/value-whitelisted, including precisely BB4B write `7E24=01`, 6AA2 read `0002=10h`, 6AB2 read `7E24=01`. Unknown accesses fail closed. No clock, real 10-minute waiting, USB enumeration, physical rail, SATA flush/park, error completion or natural ingress claim.

## Actual execution results

Two complete 64-pair stock/candidate matrices in each of two fresh CLI invocations (same ABI15 engine and oracle); both reports byte-identical. Cases vary W2 bank (2), register bank (4), internal runtime bit (2), BB21 signal (2) and initial callback bytes (2). Correct and expected pre-F07 **full CPU IRAM/SFR state plus permitted XDATA site/value snapshot match** on stock and candidate in all 64 cases.

| Condition | Cases per matrix | Stock executed PCs from 6A99 to 6B37 | Candidate PCs | Shared result |
|---|---:|---:|---:|---|
| Runtime disabled | 32 | 2 | 1 | IRAM, modeled XDATA, UART **and all SFR equal** at dispatcher return |
| Runtime enabled | 32 | 9 | 1 | IRAM, modeled XDATA and UART equal, **SFR differences at dispatcher return** |

The 32 runtime-enabled cases reach original source-backed timer reads `6AA2: MOVX @0002=10h` and `6AB2: MOVX @7E24=01`; candidate's F07 shortcut suppresses those two reads and 8 instructions. **Critical new qualification delta:** at the return PC `0x7CDD` the candidate retains different **DPL (SFR 0x82), DPH (0x83), PSW (0xD0) and ACC (0xE0)**. For example stock DPTR=7E24, ACC=01, PSW parity bit0=1; candidate DPTR=DF58, ACC=00, parity bit0=0. Other PSW bits including selected register bank remain equal. All 32 runtime-enabled cases have precisely this four-register divergence (register-bank values otherwise vary). Runtime-disabled cases have no SFR differences.

**Interpretation:** same IRAM, equivalent modeled device-register values and matching dispatcher return PC **do not establish full caller ABI/noninterference**. Whether original caller(s) read those registers before overwriting them, and whether such reads have safety relevance, requires independent original CODE/stack/consumer evidence. This difference is an actionable *open compatibility question*, not proof of actual physical failure nor an accepted ABI exception. Do not silently classify this exact candidate as register-equivalent or promote EQ3.

Three negative controls: stock incorrectly used as candidate fails expected instruction-count bypass; deliberately false XDATA0002=0 is rejected at exact PC 0x6AA2 rather than inferred as hardware state; full-SFR-equality oracle is refuted in enabled-runtime branch. Both W2 banks show identical normalized behavior, source-produced and callback steps are asserted, trace digest SHA256 `48fb485fbb657d49cc6a0567451f4dac10ff3125149098228dc2f972cd9f1b6f`.

## Reproduction and immutable evidence

- Source: `research/recovery/classic/qualify_standalone_source_chain.py`, Git blob `d0ed2f290111af5f7adc5217e1db283cd919d5fc`, author source SHA256 `1d4718f72715178c0b3955c8433fa75cba63587028c0b9108ff1c1e17bb5e47e`, initial source clean committed at `69c65f408fbc4fbb68993ac211d87e8fb35f5430` (earlier transient Git commit had extraneous SFTP transport footer; corrected before validation/publishing this handoff).
- Exact machine report: `STANDALONE-SOURCE-CHAIN-ABI15-RESULT.json`, blob `6168e502399abcce18b8acc7700fbe1ddf4e7f5c`, stdout SHA256 `510bbb64f8dfbdc15065ef078a1d9a0f003541882506dec3735de349a3e0f7d4`. Two separate invocation reports byte-identical and each contains two passes.
- EMU source exactly pinned in script: gateway blob `1eba3b839709be5b089740a47b0e237f4248bd9d` plus 11 additional original ABI15 source/core module Git blobs, verified against role-separated working-tree input. Python 3.12.3, ABI15 C native engine on persistent VM, `orico-run --heavy classic`, successful exit0 and deterministic report. The temporary source/result were handled only under CLASSIC scratch and GitHub source/docs; no modified firmware image exported.
- Reproduce with `python3 research/recovery/classic/qualify_standalone_source_chain.py --private-root <authorized CLASSIC private owner-source root> --emu-root <pinned EMU source checkout>`. All supplied source blobs and original/candidate hashes are fail-closed. No fresh owner input needed beyond existing authorized lab copies.

## Dependencies, acceptance, and next decisive step

Latest DIAG.8v confirms stock USB copies, not an external-programmer recovery drill. W01/EMU/GHIDRA independently need to resolve **consumer liveness of ACC/DPTR/PSW** following `6B43 -> 7CDD`, including stack/bank/interrupt context, and ordinary producer of 7702/7CCF admission. If registers are caller-visible, derive a minimal original-semantics preserving remedy **before** proposing any new edited image; W08 would own builder/provenance, AUDIT independent evaluation. Scope must remain separate from full Classic and from the initial historically pinned EQ standalone image.

Result 019 demonstrates new executed firmware code and a concrete SFR noninterference gap, not G2 completion. All four formal AUDIT blockers OPEN, G0/G3 physical recovery incomplete, EQ0 documentary preparation only, EQ1/2 NOT ADMITTED, EQ3 BLOCKED, EQ4/5 not admitted/run, W08 export hold unchanged. No production disks, device commands, new firmware output, external hardware procedure, or release approval.
