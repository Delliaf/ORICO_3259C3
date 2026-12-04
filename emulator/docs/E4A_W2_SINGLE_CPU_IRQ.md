# EMU E4A — uninterrupted original W2 reset → natural EA → virtual IRQ43 → original RETI

Date: 2026-12-04. Owner-controlled ORICO_3259C3 project, existing `research/emulator` / PR #16 / issue #15, coordinated on issue #17. This implements a larger **new native-original execution region**, using the existing ABI15 native CPU engine. No firmware changes, no physical operations or bench authorization.

## New machine-code behavior

Previous DIAG.8x independently established that original stock W2 naturally executes `8663:D2 AF` (`SETB EA`) at the first third callback, changing `IE=04 → 84`. It had to construct a *second* native IRQ-capable CPU and transfer an original PC, all 256 IRAM bytes and all 128 SFR bytes to test a hypothetical interrupt vector43. The new EMU module eliminates **that state transfer**.

`emulator/tools/w2_same_cpu_irq_full.py` starts the exact original native W2 CPU at `PC=0000` under the already-qualified `LoopBus` and `UartBoot` observational profile. It does not initialize, patch, restore or substitute the CPU's PC, stack, IE, SP, IRAM, SFR or 6C/6D callback pointer after reset. It traverses the actual original boot and foreground instructions. The first naturally encountered `7CDD` third callback has `IE=04`, `bit10=1`, `6C/6D=8618`. Original `8663` then enables EA, and the next natural `7CDD` has `IE=84`, `bit10=1` and `6C/6D=7F5D`.

Only at that exact *originally reached* PC and state does the new explicit `CpuSession.bind_w2_postboot_irq_lab` attach one previously empty virtual IRQ source `synthetic-vector43`, binding **hypothetical** IE bit2 to vector `0043`. All 256 IRAM, 128 SFR and PC bytes are compared immediately before and after the binding, so the bind itself cannot silently manufacture EA, callback state or a return stack. The original constructor prohibition on IRQ at W2 boot remains untouched. Wrong PC, early IE=04, callback pointer, bit10, source/vector, prior pending/active/masked IRQ or binding twice are rejected atomically.

The harness requests that single **synthetic** interrupt. The *same* native CPU allocation then executes original `0043:LJMP 8721`, original ISR `8721` and original `87A3:RETI` returning to the interrupted, naturally reached `7CDD`. The original software bit10 and pointer determine original computed `7F5D` dispatch through `5AE6`. Under explicitly modeled ISR inputs, the original `8745` may write XDATA `35B2=01`, and the ordinary original callback can then enter `D903`.

## Exact site-only XDATA overlay

The original boot/foreground `LoopBus` remains unchanged and owns its earlier exact observations and zero-loop provenance. `NativeIrqLoopBus` adds a **separate ledger**, only after the actual W2 postboot gate:
- exact original ISR `PC/address/direction` sites imported from the pinned DIAG.8w `original_irq_event_8w.py` evidence;
- exact original `7F5D/D903` callback `PC/address/direction` sites from `original_dispatch_d903_8w.py`;
- `XDATA 2,35B2,35B3,35B8,35BC,7CFF` values cloned from the already *executed original boot bus* only if those specific values were observed/known;
- external **virtual** `7CE0` status `00,01,10,11`, `7CD0` payload `00,05`, `7CD4` data `00,03`, and `7CFC=00`; write-only `7034,7CFD` start as explicit placeholders and are not read before their relevant original writes.

Unknown site/read/write is refused; no implicit generic peripheral RAM, IRQ flag generation, hardware clock, SATA/USB bridge, W1/W2 linkage, W1C interpretation or physical state change is inferred. The dual-ledger native CPU+bus snapshot validation independently checks original boot history and every overlay write/read. Original IRQ overlay state is replayed exactly; malformed source/value history is refused rather than silently accepted.

## Reproducible matrix

The complete new matrix is **64 full original native reset runs**, not 64 forks of a copied state: 2 unchanged logical W2 views ×2 existing bounded original boot input profiles `(config,status,XDATA2)=(0,0,00)` and `(1,3,10)` ×4 explicitly chosen IRQ statuses ×2 payload bytes ×2 delta bytes.

| Result per full run | Count |
|---|---:|
| Original native instructions before the new IRQ event | 2,636,416 |
| Additional native steps including original ISR/foreground callback | 3,176 |
| Synthetic vector43 IRQ admissions to the **same CPU** | 64 |
| Original native ISR `RETI` completions | 64 |
| Original `8745` writes to 35B2 / original `D903` entries | 16 / 16 |
| Strict ISR/callback XDATA overlay accesses | 656 |
| Exit frontier `7FD0` / `7FA7` / `7F81` | 48 / 8 / 8 |
| Exact in-session original CPU, IRQ and complete dual-bus replay checks | 64 |

The normal first callback remains naturally IE04/8618 and the second is IE84/7F5D; no preload of either IE or callback is permitted. A supplemental 8-case `w2_same_cpu_irq_gate.py` verifies negative early admission and the first strict boundary at `872C:XDATA7CE0` without enabling any ISR MMIO.

First completed private report has normalized matrix SHA256 `c3c323d93c72bcd7522bcc6f85c14283b6069012d50b995e5129c6c0509a2d58` and raw report SHA256 `2fbb6d0e67ba1606f94cdb69c6a4f8f82790b50dd5142ac59ac034680596dedd`. Full exact read-only original ZIP remains only in the authorized server scratch; the original unchanged 512-KiB baseline SHA256 is `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`. Two independently launched complete original-native process reports were byte-identical (full-file SHA256 `2fbb6d0e67ba1606f94cdb69c6a4f8f82790b50dd5142ac59ac034680596dedd`). Entire Python regression: **247/247 PASS (34.865 seconds)**, including four new strict late IRQ source-only tests; unchanged native C CPU regression: **18/18 groups, 598,884 step/trap PASS**, 256 opcode classifications. The supplemental strict 8-case pre-ISR-boundary experiment also passed. Never publish raw owner firmware in the repo.

## Reproduce

```sh
python3 -B -m emulator.tools.build
python3 -B -m emulator.tools.w2_same_cpu_irq_gate <private-original-archive> --out <new-private-gate-report>
python3 -B -m emulator.tools.w2_same_cpu_irq_full <private-original-archive> --out <new-private-full-a>
python3 -B -m emulator.tools.w2_same_cpu_irq_full <private-original-archive> --out <new-private-full-b>
cmp <new-private-full-a> <new-private-full-b>
python3 -B -m unittest discover -s emulator/tests -q
cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic emulator/core/cpu.c emulator/tests/test_cpu.c -o emulator/build/test_cpu
emulator/build/test_cpu
```

## Explicit evidence boundaries / follow-ups

**What is now directly supported:** an unbroken *original* W2 native CPU session from reset to software-enabled EA and through an explicitly requested virtual vector43 interrupt, its original ISR/RETI, the original 7F5D computed dispatcher, and the original D903 choice under fixed synthetic status inputs. This is stronger than DIAG.8x's distinct-CPU fork, but inherits its virtual input hypotheses.

**What is NOT supported:** actual silicon interrupt producer or real IE-bit2/vector43 mapping, hardware `7CE0/7CD0/7CD4/7CFC` status meaning, real XDATA `000F` bit4 source, actual W1/W2 transport synchronization, production USB/UAS/SATA/ATA DMA behavior, drive spindown, head parking, recovery, storage persistence, or safe firmware flashing. Host boot fixture is not a hardware trace. No F03/F05/G0–G6/EQ/release/physical gate is closed.

Next: investigate actual source and timing for vector43 and the exact virtual XDATA inputs with DIAG/W01/GHIDRA; use natural original execution to connect further W1/W2 and transport callbacks only after independent evidence. Do not equate modeled status with a real device measurement.
