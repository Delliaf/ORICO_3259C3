# DIAG.8ac — original W1/W2 SFR E8 lexical differential and pre-read gate interposition

2026-12-04; DIAG PR14; unchanged original stock ORICO 3259C3 JMS561U firmware version 105.1.0.7. Original full 524288-byte image SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`. Owner private ZIP SHA256 `81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311`; raw original private archive never published/re-uploaded. Same pinned native original 8051 ABI15 source `3fcd1e8d4da4daad0c1bfa87b4e370147840bf2d` (library SHA256 `62635233a9e9c399aab6aef070616a570168d3a9e5dd9db70136cd909c633f13`, Python 3.12.3, GCC 13.3.0). Both original logical W2 CODE views are identical and tested; W1 windows different. No real device, physical IRQ, USB command, firmware modification, artificial SFR E8 emulation or storage operation.

## 1. Independent original W1/W2 exact E8 opcode-pattern differential

`original_w1_w2_sfr_e8_8ac.py` compares **all four original logical CODE views** from the original owner archive. W1 first view 44540 bytes, W1 second view 10236 bytes, two W2 views 65520 bytes each and byte-identical. Exact raw opcode-byte substrings associated with selected *direct* 8051 SFR0xE8 access:

| Reference class | W1 view0 | W1 view1 | Both W2 views |
|---|---|---|---|
| `85 E8 xx` MOV direct,E8 (read SFR E8 into direct) | 0 | 0 | D4AC→IRAM6E, D4C0→IRAM6F |
| `85 6E E8`, `85 6F E8` MOV E8,direct | 0 | 0 | D71E←IRAM6E, D72F←IRAM6F |
| `75 E8 xx` MOV E8,#imm | 0 | 0 | 0031←03, A968←02, D4DF←02, DC55←02 |
| `E5 E8, F5 E8, 43 E8, 53 E8, 63 E8, 05 E8, 15 E8` | One isolated raw **43 E8** substring at 6300 | 0 | 0 in these classes |

**Critical W1 false-positive classification**: W1 view0 byte pattern `43 E8` at 0x6300 is **not** an ORL SFR E8 instruction. It is the *second and third bytes* of the original anchored `0x62FF: 75 43 E8` = `MOV direct 0x43,#0xE8`, followed by `75 44 1C`. The two-byte raw scanner alone would incorrectly label this W1 as direct SFR0xE8. This checkpoint explicitly checks enclosing instruction bytes to exclude such a false positive, while reporting the raw candidate transparently. W1 might have additional unscanned opcodes, indirect/aliased SFR access, separate bank/ROM behavior or a different mapping, and W1 actual execution reaching 0x62FF has not been proven. **The supported claim is ONLY absence of validated W1 direct E8 instruction among these selected exact opcode encodings**, not that W1 cannot access E8 or that hardware E8 belongs only to W2.

Original scanner result SHA256 `9ee14259f6bfe14f09273c3cebaa90114241f092c830c431e6eb8e8a8e71b5d0`. Second complete process byte-identical. Three explicitly wrong lexical/decode hypotheses reject with exit1 (ignore raw W1 candidate; omit W2 D4DF literal; misinterpret W1 62FF/6300 instruction boundary).

## 2. First native gate *pre-E8* program state interposition; no hardware E8 bypass

`original_e8_gate_interpose_8ac.py` extends DIAG8ab's strict native original `D49F` and `D4B3` IE-save prefix state, but **does not execute or override any unknown SFR E8 instruction**. The first call starts at one of the **15 actual literal original `LCALL D49F` (8) or `LCALL D4B3` (7) callsites**, with original gate latch bit08 or bit0B initially clear; no synthetic new opcodes or body. It executes exactly seven original native 8051 instructions per first call, stopping **just before** original E8-read SFR at D4AC (channel bit08) or D4C0 (channel bit0B). The original first LCALL return frame and SP=0x71 are retained, original IE=00/01/80/81 saved in channel-specific software-bit pair, and original IRAM6E/6F sentinel values remain unchanged.

**Explicit artificial PC interposition, not original interrupt entry:** At that pre-read boundary, the test copies the *exact existing same-CPU native snapshot*, changes **only PC** to a second, different/same **actual original literal LCALL callsite**, and then executes the second original `LCALL` and normal D49F/D4B3 bytes. It neither requests a vector IRQ nor asserts real original firmware can get a second caller while the first save remains unfinished. Stack remains nested in the same CPU (first original return frame preserved in IRAM70/71, new second LCALL at IRAM72/73). No SFR E8 read/write is executed; no unknown hardware model is introduced. This is a deliberately bounded **counterfactual control-flow question**: how does real firmware's *already saved software state* respond if another call is interposed before hardware read?

Full cross-product 2 original W2 views ×15 original first caller sites ×15 original second caller sites ×4 8051 register banks ×4 original IE inputs `00,01,80,81` ×2 seeded other-channel latch states = **14400/14400 native original two-stage scenarios**, total **100800 first-prefix original instructions +57536 second-stage original instructions =158336 stock 8051 native instructions**. Matrix results:

| Second LCALL after first pre-E8 stop | Cases | Original result |
|---|---:|---|
| Same original save channel already latched (D49F→D49F or D4B3→D4B3) | **7232** | Original JB skips directly to RET; preserved first-frame stack and no second E8 read |
| Opposite channel already latched by selected fixture | **3584** | Original JB skips to RET; no second E8 read |
| Opposite channel initially unlatch, so fresh prefix is entered | **3584** | Original second gate sets its own bit/IE saved pair; reaches **its own distinct pre-E8 boundary**, with SP=0x73, original first-frame unchanged |

Aggregate **10816 second-call native RET** and **3584 independent second-gate pre-read frontiers**. Real IE saved-bit relationships independently checked in both stages, and saved IRAM6E/6F still unchanged because no E8 read has executed. The only modified source PC is marked `artificial_PC_interposition=true` on every recorded row. **Nothing in these results proves physical interrupt reentrance, real IRQ/vector delivery, E8 read timing, or partial-save state under actual silicon.** Even a real interrupt handler may never call these save gates; no such caller path is asserted. This is test-only control-flow interposition, **not a detected firmware race, data-integrity vulnerability, unsafe disconnect or patch rationale**.

Original native two-stage result SHA256 `48dbe0e959a3a8236f959c7d9f6d53dd3e87fb1682e3e181caf2de72ab00a4f7` (verify the exact file hash in script output; committed runner's reproducibility is its oracle). Full second run byte-for-byte identical. Three deliberately incorrect controls exit1: same-channel second gate incorrectly re-enters E8, first latch incorrectly protects opposite channel, or fresh opposite gate incorrectly avoids its second native call frame.

## Conclusions and open dependencies

The original stock **software** uses two distinct E8 save/restore channels, bit08/IRAM6E and bit0B/IRAM6F, with IE state copied before the E8 read. This is source-level established across DIAG8ab and new stage-specific original LCALL witnesses. A single gate latch does *not* guarantee the other latch, and the original source clearly admits both channels in an artificial interposed native state. However a genuine physical SFR E8 specification is still missing, and all actual-native fresh transitions at D4AC/D4C0 and writes at DC55/D71E/D72F remain strict unknown hardware barriers; we did not create an E8 stub or claim original complete E8 save/reset/restore on silicon. W1 direct literal result demonstrates a real false positive at code-offset6300 and keeps W1/W2 separate until true inter-domain evidence. Public generic 8051 implementations or names like EIE in unrelated MCUs cannot substitute for JMicron's actual private map.

Two positive files repeated exactly, six deliberately false oracle controls rejected by exit1. Combined *14400 native scenario rows,158336 original instructions*, plus two-W1/two-W2 lexical comparison; no physical trials. Any inference of real device IRQ source or save/restore side effects remains prohibited. Next DIAG priorities: hardware evidence for actual SFR E8 read/write and IE/IRQ vector relationship; audit W1 decoded real program boundaries versus raw matches with GHIDRA; original machine-code caller ingress beyond selected PC fixture. Keep ADR-0004 separate EQ1/2 **NOT ADMITTED**, EQ3 BLOCKED, G0/G3 and four F03/F05 findings unchanged. Owner originals remain private and unchanged.

## Offline rerun

Use verified local owner original ZIP and pinned original ABI15 native CPU build. Ensure prior `original_e8_save_gates_8ab.py` is alongside both scripts:
```sh
python3 -B original_w1_w2_sfr_e8_8ac.py OWNER_ORIGINAL_ZIP > images.json
python3 -B original_e8_gate_interpose_8ac.py OWNER_ORIGINAL_ZIP > interpose.json
# Rerun, cmp each byte-for-byte; verify SHA256 pinned above.
python3 -B original_w1_w2_sfr_e8_8ac.py OWNER_ORIGINAL_ZIP --wrong-W1-literal-E8-oracle
python3 -B original_w1_w2_sfr_e8_8ac.py OWNER_ORIGINAL_ZIP --wrong-W2-opcode-oracle
python3 -B original_w1_w2_sfr_e8_8ac.py OWNER_ORIGINAL_ZIP --wrong-W1-decode-oracle
python3 -B original_e8_gate_interpose_8ac.py OWNER_ORIGINAL_ZIP --wrong-reentry-reads-E8-oracle
python3 -B original_e8_gate_interpose_8ac.py OWNER_ORIGINAL_ZIP --wrong-shared-latch-oracle
python3 -B original_e8_gate_interpose_8ac.py OWNER_ORIGINAL_ZIP --wrong-frame-oracle
# All six deliberate wrong-oracle controls exit1.
```
