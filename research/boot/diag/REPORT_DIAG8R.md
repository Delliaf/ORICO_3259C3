# DIAG.8r — stock callback shadow save, restore, cancel and original foreground gate

2026-12-04; DIAG workstream PR14 / issues #1 #6 #17, additive to DIAG.8q. Original owner-supplied JMS561U stock firmware **unchanged**; all activity performed in assigned DIAG scratch only. Native EMU ABI15 executor with exact opt-in W2-reconnect profile. Neither emulator branch nor other workers' worktrees were modified. No owner hardware/device operation, firmware image or raw backup publication. **This is original-code execution with controlled observations, not proof of actual physical unplug/reconnect, SATA flush, retained nonvolatile state or autonomous IRQ admission.**

## Pinned byte evidence and interpretation limits

Original archive `resources/owner_backups/binaries_only.zip`, resource commit `02e86fadfa8a4565642de6768beb4f3325f31f56`, SHA256 `81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311`; internal original images both 524288 B and SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`. Verified by original archive digest+CRC gate in EMU importer. Two stock W2 logical views identical. EMU source snapshot `08ac7b52c35b42d9525329f606e735ac42803347`, `emulator/core/cpu.c` blob `8bd89b80d7070b0d1ba7bcf152de7ce7e80ff596`. Rebuilt ABI15 native library SHA256 `62635233a9e9c399aab6aef070616a570168d3a9e5dd9db70136cd909c633f13`; GCC13.3.0 and Python3.12.3.

New independently connected code-local sequence:
- `DCA2`: `D2 15 90 34 22 EE F0 A3 EF F0 22`; SETB software bit `0x15`, save R6/R7 to XDATA `0x3422/0x3423`, RET.
- `DA0E`: `C2 15 90 34 22 E0 FE A3 E0 8E 68 F5 69 22`; CLR bit0x15, read those XDATA bytes and restore IRAM pair `0x68/0x69`, RET.
- `DD40`: `C2 15 E4 90 34 22 F0 A3 F0 22`; CLR bit0x15 and clear both bytes at 3422/3423.
- Original `D2DB` checks `JNB 0x15`: set -> LCALL DA0E -> bounded UART tail; clear -> IRAM `68/69=BB21` -> bounded UART tail. No inference that XDATA region is persistent or that this represents actual power-loss recovery.
- Original W2 foreground `7CB0`: LCALL DD40 -> MOV R7,0x69 / MOV R6,0x68 -> LCALL DCA2 -> overwrite IRAM68/69 with `DB06`; test stops at `7CC0`, before any unknown continuation.
- Original `7C7B`: read XDATA0002, inspect bit4; for bit4=0 read/modify `7054`, write `7C04`, read `7058`; software bit0x07 and XDATA7058 bit4 select whether `7CB0` is entered. **XDATA7058=0x14 is a deliberately supplied hypothetical bit4=1 input, not a measured owner hardware state**. Previously modeled `7058=0x04` falls into skip path. Explicit UART TI observations are synthetic. No external I/O or defaults beyond each finite fixture.

## New actual original-code tests

### 8r-A: isolated original shadow/cancel/restore, source `shadow_roundtrip_8r.py`

288 finite scenarios (two W2 views × four CPU register banks × six original D2DB pointer-producer sites × three distinct saved pointer values × save or cancel). Original `DCA2` stores pair and sets bit15, optional original `DD40` clears, original literal producer writes D2DB, and separately staged original `7CCF/5AE6` indirect dispatcher enters **original D2DB**:
- **144/144 save-and-restore** paths call original DA0E, return saved pointer exactly, consume bit15, and next explicitly staged dispatcher reaches that address without executing unknown target.
- **144/144 save-then-cancel** paths keep bit15 clear, select BB21, and do not read saved shadow on D2DB. DD40 clears modeled XDATA bytes. Strict XDATA read/write permissions only at DCA8, DCAB, DA13, DA16, DD46, DD48; any other address/site traps.
- For original saved pointer DF58 only, second dispatcher executes original RET and returns to 7CDD with proven SP, rather than merely stopping at the target.
- 14,736 native original instruction steps, 336 synthetic UART TI observations. Two launched invocations byte-identical result SHA256 `b187336c47f23cbcbcd6d7fff7453c1bb69370548807c99e75a8a43becba2e20`.
- Wrong-cancel oracle (incorrectly expecting saved callback after actual cancellation) fails exit1 at effective pointer comparison.

### 8r-B: exact original foreground-call suffix `7CB0` → `7CC0`, source `foreground_shadow_8r.py`

24/24 original-code paths across both W2 views, four register banks, and three known prior callback pointer values. Source code itself calls both DD40 and DCA2 (not manually entering them), clears then saves the previous pointer, sets bit0x15 and selects IRAM callback DB06. **504 original instructions**, all strict four XDATA writes at the exact original sites. Identical replay SHA256 `69b3a5bb21ae77dbd34f016fee969dd38f1c254791b92c15f18ee4b8570c59a3`. Entry to 7CB0 remains explicitly staged.

### 8r-C: original 7C7B conditional gate, source `foreground_gate_8r.py`

64/64 finite gated executions over two views, four register banks, two prior callback values and four explicit XDATA/soft-bit combinations. With XDATA0002 bit4=0, XDATA7058 bit4=1 (`0x14`), software bit0x07 clear, the original code reaches DD40/DCA2 in 16 cases; 48 other combinations skip the save path. Strict bus only at specific original read/write sites; source STOP at 7CC0. 1,872 instructions, 112 synthetic UART TI injections. Repeated byte-identical SHA256 `50e16da503af417416a9e0875231ba56d139839c1fad528a253a171e21f7cea8`. Neither XDATA7058 bit4=1 nor the observed software-bit setup is verified as a real link event.

### 8r-D: chained 7C7B gate + original save + later original D2DB restore

`foreground_chain_8r.py` retains **the same native CPU, IRAM, SFR and XDATA shadow state** between the original 7C7B branch and later original calls. It separately enters the genuine original `4A48` pointer producer, then `7CCF/5AE6/D2DB`, then another explicitly staged `7CCF/5AE6` to confirm the next pointer, without executing unqualified callback targets:
- 64/64 paths across the same finite four gated combinations; **16 restored original callback pointer**, **48 selected BB21** after skipped shadow save.
- Original `DA0E` reads XDATA3422/23 only when bit15 is set, and no fabricated restore in other 48.
- 4,192 original instruction steps and 176 synthetic UART TI observations; exactly repeated SHA256 `d7586673c617626d96b212d7f6a719214d9baff729f4143f937f7fb65cf6871f`.
- Wrong-gate oracle (inverting expected saving) rejects exit1. This is staged original CODE continuity across the tested slices, **not naturally scheduled reset→event→D2DB execution**.

## Reproduce

Export `emulator/` from pinned EMU commit into a **fresh private DIAG scratch**; do not touch anyone's worktree, physical device, production HDD or flash. Build `python3 -B -m emulator.tools.build`. Place these four DIAG scripts beside exported `emulator` directory and run with exact verified original owner-local ZIP path:
```sh
python3 -B shadow_roundtrip_8r.py ORIGINAL_OWNER_ZIP > shadow.json
python3 -B foreground_shadow_8r.py ORIGINAL_OWNER_ZIP > suffix.json
python3 -B foreground_gate_8r.py ORIGINAL_OWNER_ZIP > gate.json
python3 -B foreground_chain_8r.py ORIGINAL_OWNER_ZIP > chain.json
# Re-run each and cmp for byte-identical result.
python3 -B shadow_roundtrip_8r.py ORIGINAL_OWNER_ZIP --wrong-cancel-oracle   # expected exit1
python3 -B foreground_chain_8r.py ORIGINAL_OWNER_ZIP --wrong-gate-oracle    # expected exit1
```
Only sanitized source, findings and hashes are committed; full raw result files remain in private DIAG scratch. Data-integrity claims apply to this bounded contract only. **No measured XDATA volatility/retention across actual reset or transport disconnect**, no producer admission, physical standby, timer tick, rail, head park, SATA persistence, owner/board pin mapping or firmware image validation. The 8r-D staged original 4A48 producer and second 7CCF caller are not proven ordinary automatic foreground transitions. No F03/F05 formal blocker, G0–G6/EQ stage or release/export hold changed.

Recommended next DIAG/W01/EMU/GHIDRA work: recover upstream natural provenance for the 7C7B XDATA7058 bit4=1 condition and bit0x07, and for **ordinary event admission into one of six D2DB pointer producers**. Seek actual original reset/IRQ/foreground traces rather than synthesize link/clock values. Confirm XDATA3422/23 region physical meaning independently before making persistence claims.
