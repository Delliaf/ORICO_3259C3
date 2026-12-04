# DIAG.8y — original W2 EA→DD22 IRQ timing window and competing 7CE0 ack semantics

2026-12-04; source-only original firmware ORICO 3259C3/JMS561U, original stock version 105.1.0.7. Exact baseline two logical W2 CODE views from immutable owner 524288B image sha256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`, private owner ZIP sha256 `81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311`. No original binary added or edited, no USB device/disk/PSU access. Unmodified pinned EMU ABI15 native 8051 CPU source `3fcd1e8d4da4daad0c1bfa87b4e370147840bf2d`, library sha256 `62635233a9e9c399aab6aef070616a570168d3a9e5dd9db70136cd909c633f13`; GCC13.3.0, Python3.12.3. Two added exact-source Python tests; both full positive reports repeated byte-identical; four deliberate false-oracle controls individually rejected with exit1.

## New primary finding: a software event-guard clear window immediately after *natural* SETB EA

DIAG8x established that normal (modeled original stock) reset reaches **0x8663 D2 AF** (SETB EA), turning IE SFR byte 0x04→0x84 and later enabling natural callback 7F5D. New W2 original bytes beginning **0x8663**: `D2 AF 12 DD 22`: after original SETB EA, code immediately performs **LCALL 0xDD22**, whose original bytes are `E4 90 35 B2 F0 90 35 B3 F0 22` (CLR A; write **zero** to **XDATA35B2/35B3**; RET). The previously confirmed original vector43 interrupt routine 0043→8721 conditionally writes **XDATA35B2=1** at 8745 when XDATA7CE0.bit0=1 and XDATA7CD0=0. Thus software can clear the *same* event guard just produced by the ISR, depending on relative instruction ordering.

`original_irq_clear_window_8y.py` captures the **actual original native reset-derived PC=0x8663 and full 256-byte IRAM/128-byte SFR state** without setting IE, CPU PC, callback bit or stack in the original startup trace; four captures = both W2 views × pinned two startup tuples `(0,0,0)` and `(1,3,16)`. Each capture has **IE=0x04**, original callback pointer6C/6D=0x8618 and original bit10 already=1. The source startup path executes **164404 native original instructions** across four distinct reset captures. A distinct (not continuous-from-reset) IRQ-enabled native CPU instance copies the original CPU PC/IRAM/SFR unchanged. Only a **hypothetical** IE bit2→vector43 IRQ binding and XDATA7CE0/7CD0/7CD4/7CFC status values are added to its strictly scoped bus; original previously known XDATA35B2/35B3/35B8/35BC are carried from the bounded reset contract. Both actual simulated IRQ-timing variants below use original W2 code and real native IRQ entry/RETI/8051 stack handling.

| Conditional test window (original code) | Model IRQ delivery and original continuation | When original ISR writes35B2=1 |
| --- | --- | --- |
| **Pre-clear**: synthetic request pending **before executing PC8663** while IE04 | Native CPU cannot deliver IRQ at IE04; original PC8663 SETB EA executes to IE84. **The pending request is delivered immediately afterward**, native original ISR enters and RETI returns to PC8665. Original **8665 LCALL DD22** then writes XDATA35B2=0 and 35B3=0, stopping at original PC8668. | Guard is observed as **1 after ISR**, then becomes **0 after original DD22** |
| **Post-clear**: synthetic request after original **PC8665 LCALL DD22 has completed** | Original 8663 SETB EA and original 8665 DD22 run with no queued IRQ, and guard becomes0 at PC8668. Synthetic request **then** enters original ISR and RETI returns to PC8668; no later code is assumed. | Guard remains **1 at bounded PC8668** when ISR writes it |

Matrix **192/192 complete** (2 W2 views ×2 original reset-input tuples ×2 windows ×six explicit hypothetical XDATA7CE0 values 00,01,02,03,10,11 ×2 XDATA7CD0 payload values 00,05 ×2 XDATA7CD4 values 00,03). Native original post-handoff retired **7312** instruction steps; **192** synthetic IRQ entries/native RETI returns; **48** original ISR guard producers, **24 pre-clear guard erasures** and **24 post-clear guard preservations**. All cases prove actual original SETB EA and native original DD22 LCALL/RET, original ISR at correct vector PC, native ISR return to interrupted PC, preserved original CPU IE and SP. Output SHA256 `f32218bc56eb4b1c9870a5da8c43143f6ce5296682e890f083b15e0110d2f789`; full second run byte-identical. Two false-oracle controls independently reject the mistaken assertions that pre-clear IRQ guard survives original DD22 or post-clear IRQ guard is erased despite DD22 preceding IRQ.

**Precise scope:** this is a conditional **firmware software ordering property**. Original stock 8663 and 8665 *do* execute in the prior native reset trace; however IRQ request timing, eligibility mapping and ISR XDATA status bytes are synthetic. A genuine hardware IRQ may not be routed/eligible at this point, and **no physical lost event is observed or claimed**. Subsequent original PC8668 and later callback/path may transform the guard further: the post-clear trace intentionally stops at PC8668 and does **not** prove persistence until D903 or actual reconnect/drive power. This particular window's sensitivity is material for avoiding incorrect simplifications of stock interrupt lifecycle and for eventual hardware timing evidence requests, not an unsafe patch recommendation.

## New complementary finding: x7CE0 ack/write semantics are an unresolved *hardware dependency*

`original_irq_ack_models_8y.py` runs unchanged original W2 ISR from an explicitly modeled native synthetic vector43 entry/real RETI with a strictly scoped XDATA bus under two deliberately competing interpretations of **writes to XDATA0x7CE0**:

- **Ordinary RAM-byte model:** original MOVX writes replace the register value with the literal CPU write; the ISR's final write0 at PC877D leaves status0.
- **Hypothetical write-one-to-clear (W1C) model:** a CPU write `v` clears bits set in `v`, does not change others (`new=old & ~v`). In this model, final original write0 at PC877D **does not clear pending status**; a literal01 at PC8735 clears bit0 only, and literal10h at PC8751 clears bit4 only. This is a counterfactual implementation of an unknown peripheral, **not observed silicon semantics**.

Matrix **640/640** original native ISR cases = two W2 views ×4 register banks ×ten explicit statuses `00,01,02,03,10,11,12,13,80,FF` ×two payloads 00,05 ×two delta inputs 00,03 ×two bus models. **19,328 original native instructions**, **640 real native IRQ enter/RETI**, **160** exact original 8745 guard writers overall. CPU writes and original PC/PSW/SP outcomes remain original stock in both models; only modeled peripheral *readback state* after writes differs.

| Input XDATA7CE0 | Original W2 CPU values written | Final under RAM model | Final under hypothetical W1C |
| --- | --- | --- | --- |
| `00` | none | 00 | 00 |
| `01` | 01, 00 | 00 | 00 |
| `10` | 10, 00 | 00 | 00 |
| `11` | **01, 00** (bit0 branch takes priority; bit4 branch skipped) | **00** | **10** |
| `02` | 00 | 00 | **02** |
| `FF` | **01, 00** | **00** | **FE** |

Across 320 W1C cases, **224** leave a nonzero register status; **96** retain bit4. The hypothetical W1C model raises the possibility of pending/unacknowledged status after the original ISR, but there is **no qualified physical register read-after-write or IRQ level/retrigger contract**. No inference of actual repeated interrupt, actual link loss or unsafe storage outcome is permitted. W1C is just one possible semantics; e.g., clear-on-zero, hardware-self-clearing or separate acknowledgement MMIO could behave differently.

Result SHA256 `1457a49a6be117ec5b5cea37a19f9c63114df068e142c92d95998c542db2aa29`, second full run byte-identical; two deliberately wrong oracles (W1C behaves identically to RAM; W1C clears both bit0 and bit4 for input11h) rejected exit1.

## Evidence/reproducibility limits, next dependency, gate disposition

Combined **832 bounded, distinct native-model scenarios** (192 timing +640 competing write models), with **26,640 native original steps after the selected entry/handoff**, plus **164,404 original startup steps** across four reset captures; no claim that these are independent physical experiments. Both reports repeated byte-for-byte, all four false oracle controls failed correctly. Original W2 CODE, two CODE views, physical hardware and owner archives unchanged. Inputs XDATA7CE0/7CD0/7CD4 and synthetic IE bit2/vector43 mapping are all *software test observations*, not physically acquired signals. Both CPU models share the same EMU native ABI15 engine. The first experiment's distinct CPU instance still means no unbroken reset-to-IRQ CPU session. The ack comparison directly demonstrates that *assuming* the register behaves as ordinary RAM can materially change original software event-state conclusions.

Next DIAG/W01/GHIDRA/EMU cross-stream evidence needs: actual producer/ownership and IRQ source/IE mapping for 0x7CE0, semantics of PC8735/8751/877D writes and whether interrupt status is W1C, realistic ordering near first 8663/8665, and (separately) correlation with originally observed 7058=54 bit4 non-atomic USB MMIO snapshot. Do **not** promote these model input scenarios into proven events or actual drive protection guarantees. ADR-0004 paper-only EQ1 remains NOT ADMITTED; EQ2 NOT ADMITTED; EQ3 BLOCKED, G0/G3 and four formal F03/F05 findings unchanged. No device I/O, no candidate firmware image, flash, UART/SPI, PSU, production drives, load or physical experiment.

## Offline reproduction

In private disposable DIAG scratch with verified owner ZIP and pinned EMU ABI15 native source (build `python3 -B -m emulator.tools.build`), copy `original_irq_clear_window_8y.py` and `original_irq_ack_models_8y.py` plus existing owned `original_irq_event_8w.py`/LoopBus/UartBoot support:

```sh
python3 -B original_irq_clear_window_8y.py ORIGINAL_OWNER_ZIP > clear8y.json
python3 -B original_irq_ack_models_8y.py ORIGINAL_OWNER_ZIP > ack8y.json
# Repeat both commands and compare exact bytes and sha256.
python3 -B original_irq_clear_window_8y.py ORIGINAL_OWNER_ZIP --wrong-early-preserves-oracle # expected exit1
python3 -B original_irq_clear_window_8y.py ORIGINAL_OWNER_ZIP --wrong-late-erased-oracle # expected exit1
python3 -B original_irq_ack_models_8y.py ORIGINAL_OWNER_ZIP --wrong-W1C-equivalence-oracle # expected exit1
python3 -B original_irq_ack_models_8y.py ORIGINAL_OWNER_ZIP --wrong-bit4-after-bit0-oracle # expected exit1
```
