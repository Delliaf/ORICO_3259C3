# DIAG.8ab — independent native original W2 SFR E8 save/reset/restore interface

Date 2026-12-04; source-only original stock 105.1.0.7, no live target, USB, SPI or drive access. Both original W2 logical views from owner original 524288 B image SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`. Owner local private ZIP SHA256 `81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311`. Pinned independent native 8051 ABI15 original CPU source commit `3fcd1e8d4da4daad0c1bfa87b4e370147840bf2d` compiled library SHA256 `62635233a9e9c399aab6aef070616a570168d3a9e5dd9db70136cd909c633f13` (Python3.12.3, GCC13.3.0). Both new tests execute original byte-exact W2 original CODE only. No generated W2 firmware, private original ZIP or candidate image added to GitHub. Distinct from W01 Phase24W/X's C-lift vs semantic-C D4B3/D724 fixture evidence: this checkpoint directly exercises the actual **native original 8051** code and preserves strict hardware SFR unknown stops.

## Core structural finding — TWO original SFR E8 save/restore channels, one reset helper

Original precise original W2 instruction relationships (byte anchors independently verified on both original CODE views):

| Stock W2 PC | Original bytes and behavior | Evidence confidence |
|---|---|---|
| `D49F` | `20 08 10` JB bit08: if already latched skip directly to RET D4B2 | native original true LCALL gate |
| `D4A2–D4AB` | `D2 08; A2 A8; 92 05; A2 AF; 92 04`: set software bit08, copy IE bitA8 to bit05 and EA bitAF to bit04 | native original executes before strict E8 read |
| `D4AC` | `85 E8 6E`: MOV direct IRAM6E, SFR E8 (save previous register value) | native original **strict atomic unmodeled-sfr READ**; no value read or saved |
| `D4AF` | `12 DC 55`: following LCALL DC55 (not reachable under strict E8 read without verified SFR model) | exact original code; original continuation NOT executed in this native test |
| `D4B3` | `20 0B 10` JB bit0B: if already latched skip directly to RET D4C6 | native original true LCALL gate |
| `D4B6–D4BF` | `D2 0B; A2 A8; 92 0A; A2 AF; 92 09`: set software bit0B, copy IE bitA8 to bit0A and EA bitAF to bit09 | native original executes before strict E8 read |
| `D4C0` | `85 E8 6F`: MOV direct IRAM6F, SFR E8 (second saved-value channel) | native original **strict atomic unmodeled-sfr READ**; no value read or saved |
| `D4C3` | `12 DC 55`: second following LCALL DC55 | original CODE; not yet crossed by native E8 read |
| `DC55` | `75 E8 02`: write immediate 02 to SFR E8; subsequent unmodeled original NOP/IE-bit operations | native stops **before the E8 write**; no SFR change or subsequent IE execution claimed |
| `D713`→`D71E` | bit08-gated `85 6E E8`: MOV SFR E8,IRAM6E (restore first saved value) | DIAG.8aa true caller reached native strict E8 write; no hardware completion |
| `D724`→`D72F` | **independent function** bit0B-gated `85 6F E8`: MOV SFR E8,IRAM6F (restore second saved value) | DIAG.8aa true caller reached native strict E8 write; not fallthrough from D713 |

These two software channels establish a strong **save/reset/restore design pattern** around vendor SFR E8 with IE bit0 and EA bit7 saved separately in IRAM flag bits. **No physical meaning for vendor SFR E8 is inferred**: it might be a control, clock, lane or interrupt-related register but its true silicon map, read/write semantics, latch timing and side effects are unknown. The native CPU's conservative strict E8 trap is not a real firmware crash, and does not qualify restoration on the actual device. W01 already reconstructed comparable semantic saves/restores through a separately modeled original C lift; DIAG independently verifies original native guarded prefixes/read barriers and broad literal caller coverage, not an actual firmware full-roundtrip past E8.

## Test A — all 15 direct save-gate source LCALLs on original native CPU

`original_e8_save_gates_8ab.py` anchors every raw original byte-literal `12 D4 9F` at the **8** direct caller PCs `4407,5E0A,5E40,767F,76A5,9026,904C,A1D1` and every raw original `12 D4 B3` at the **7** direct caller PCs `6756,67D8,B2EA,C27D,CC8E,D211,D5ED`. (Exact byte-literal callsite enumeration, **not** alias-complete dynamic CFG, ROM calls or a natural physical ingress proof.)

Execute the *actual* original native LCALL from each literal PC with both W2 views, 4 register banks, two initial latch states (already latched vs first entry), four initial IE values `00,01,80,81`, and two starting saved-software-bit masks. **1920/1920 bounded cases; 9600 original native retired instructions.**

- **960 already-latched cases**: real original JB gate reaches original RET and returns to exact caller PC+3; SP restored. Only the two bytes of original return-address stack are written (verified), other 8051 IRAM/SFR unchanged. No SFR E8 access.
- **960 first-entry cases**: original stock sets the appropriate bit08/0B latch and copies actual architected IE bitA8/EA bitAF to original software bits 05/04 or0A/09. At the actual **D4AC (first channel) or D4C0 (second channel)** `MOV direct,E8`, pinned native ABI15 **refuses the unmodeled SFR E8 read**, with PC and entire CPU snapshot unchanged on refusal. Preset IRAM6E/6F values remain untouched; neither saving E8 nor following DC55 is claimed.

Full replay byte-identical result SHA256 `eaba74d660dc1d73aecb239cb0c300ed8273bfcd7169bb0d02752a2789252e86`. 3 intentionally wrong oracles rejected with exit1 (claims E8 was already saved at the strict read, an already-latched gate still reads E8, and EA/IE saved bits remain unset).

## Test B — all anchored literal writes and 25 original calls of DC55

`original_e8_write_frontiers_8ab.py` independently scans and anchors exact *byte-pattern* literal E8 references in both verified logical W2 views:

| Operation | Exact original W2 sites |
|---|---|
| `MOV direct,E8` save reads `85 E8 xx` | D4AC→IRAM6E, D4C0→IRAM6F |
| `MOV E8,direct` restorations `85 xx E8` | D71E←IRAM6E, D72F←IRAM6F |
| `MOV E8,#imm` `75 E8 xx` | **0031←03**, A968←02, D4DF←02, DC55←02 |
| Direct `LCALL DC55` `12 DC 55` | 3CDC,45D6,4623,56C3,61DF,687E,6F22,6F81,76B5,76EE,7FEB,8366,8D31,9D11,9FCA,A282,AB9F,B0C8,B329,C63D,D4AF,D4C3,D6AC,D863,DF21 |

**Important:** this is exhaustive for the **listed specific opcode byte sequences** under simple raw literal matching, not an exhaustive disassembly of all possible computed/dynamic alias accesses to SFR0xE8, mask ROM or other banks. D4AF/D4C3 callsite instruction bytes exist, but as noted above fresh native D4A0/D4B3 execution stops earlier at D4AC/D4C0. Starting a test at a candidate direct LCALL site is an explicit CPU-PC fixture, not evidence that the actual original caller naturally arrives.

Test sources: 25 original direct LCALL DC55 sites, plus native original `A963:E4 F5 A8 C2 AF 75 E8 02` (actual CLR A/MOV IE=0/CLR EA then SFR E8 barrier at A968), plus direct original `0031`, `D4DF` and `DC55`. Total **29 distinct PC-root fixtures ×two views×four banks×four IE inputs×two IRAM seeds = 1856/1856 native cases**, **1792 original instructions retired before hardware SFR barrier**. Every case reaches exactly its original E8 instruction, returns `unmodeled-sfr` SFR E8 **WRITE** with PC and CPU snapshot unchanged at that instruction; none falsely completes SFR E8 or claims DC55's subsequent IE operations occurred. The A963 path executes three original IE-clear instructions before its strict A968 E8 barrier: **IE becomes 00** regardless of its starting value; no hardware E8 write. Distinct original immediate value at PC0031 is **03**, while A968/D4DF/DC55 use **02**. These differences are source-level original facts, not controller mode interpretation.

Full byte-identical replay SHA256 `a10fb1b5f61a04f831bfa8ed675966b5a8271403b9578c82dd5fc8355b0e1478`. Four intentionally wrong oracle variants individually rejected with exit1: unmodeled E8 completes, original A963 preserves old IE, actual nested DC55 returns from E8 write, and PC0031 writes02 instead of03.

## Reproducibility, cross-stream alignment, and limits

Both full test reports byte-identical on second independent process execution, seven deliberately incorrect controls rejected with nonzero exit1. Combined **3776 original native bounded cases / 11392 actual original native retired instructions**, comprising **960 successful original latched LCALL returns**, **960 strict atomic SFR E8 reads** and **1856 strict atomic SFR E8 writes** (total **2816 strict SFR E8 barrier cases**). All loops are finite synthetic entry fixtures; **not 3776 physical hardware experiments, successful storage transfers or fully completed firmware workflows**. The first 15 direct gates and 25 DC55 direct-call candidates are grounded in actual unchanged original W2 byte-patterns; original firmware ROM/indirect dynamic references may remain.

Original W01 Phase24W/X C-lift state-save original-reference evidence (`research/boot/phase22/REPORT_24WX.md`) already modeled saved E8 and D724 completion under a distinct C-lift/semantic abstraction. This native checkpoint **does not duplicate that claim** and retains conservative refusal when original actual native hardware register is unknown. Original EMU E4A W2 reconnect model has an explicitly dedicated profile supporting known original `0031 MOV E8,#03` after reset as a bounded startup-state abstraction; **this native test intentionally does not switch on that separate synthetic profile**, and no general E8 semantics or owner silicon validation follows from it. Existing DIAG8aa D713/D724 write frontiers remain strictly unmodeled.

Next technical priority: investigate original SFR E8 silicon source, readback semantics and port/interrupt role, and coordinate EMU/GHIDRA before making any exact-site peripheral model; independently establish natural original caller arrival for D49F/D4B3/DC55, XDATA7CFC/7CE0 and IRQ. Do not equate original code design to physical hardware meaning. Physical operations none; no test-flashing or production disk manipulation. ADR0004 paper-only EQ1 NOT ADMITTED, EQ2 NOT ADMITTED, EQ3 BLOCKED; G0/G3 and four F03/F05 formal audit blockers unchanged. No change to W08/CLASSIC release, image/export or owner physical authorization.

## Offline rerun

In original private DIAG scratch with pinned ABI15 native CPU and SHA-verified owner original ZIP:
```sh
python3 -B original_e8_save_gates_8ab.py OWNER_ORIGINAL_ZIP > save.json
python3 -B original_e8_write_frontiers_8ab.py OWNER_ORIGINAL_ZIP > write.json
# repeat and compare byte-identical; SHA256 listed above.
python3 -B original_e8_save_gates_8ab.py OWNER_ORIGINAL_ZIP --wrong-save-before-E8-oracle
python3 -B original_e8_save_gates_8ab.py OWNER_ORIGINAL_ZIP --wrong-latch-oracle
python3 -B original_e8_save_gates_8ab.py OWNER_ORIGINAL_ZIP --wrong-EA-source-oracle
python3 -B original_e8_write_frontiers_8ab.py OWNER_ORIGINAL_ZIP --wrong-E8-write-completes-oracle
python3 -B original_e8_write_frontiers_8ab.py OWNER_ORIGINAL_ZIP --wrong-boot-IE-oracle
python3 -B original_e8_write_frontiers_8ab.py OWNER_ORIGINAL_ZIP --wrong-DC55-source-oracle
python3 -B original_e8_write_frontiers_8ab.py OWNER_ORIGINAL_ZIP --wrong-immediate-value-oracle
# all seven wrong oracles MUST exit nonzero 1.
```
