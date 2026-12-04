# EMU E4A — original W2: software status producer, 858E parent calls and genuine 7CD0 callback boundary

**2026-12-04** · `research/emulator`, PR #16, issue #15, LEAD #17. Original ORICO 3259C3 JMS561U immutable stock image SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`. Owner-private source ZIP SHA256 `81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311`. Both unchanged W2 logical views are exercised with native ABI15 CPU. No device I/O, firmware patch or release qualification.

## What was established, and what was not

This research builds on the previous same-original-CPU native IRQ/RETI/7F5D chain and DIAG.8z's separately staged original `858E→8593` software producer of `XDATA7CFC`. We have now recovered **two exact original direct callers** of that source and an independent original **software producer of callback pointer C7DC**:

- Original CODE **`4BAF:12 85 8E`** is `LCALL 858E` in a longer source path beginning at CPU `4B91`. The actual original branch there reads `XDATA3450`; a zero value writes `XDATA3487=00`, reads `3417`, then ORs bit3 to `3417`. A nonzero value instead writes `3487=3450−1`, bypassing the `3417` read/write, and still calls `858E`.
- Original CODE **`C7E2:12 85 8E`** is the second exact `LCALL 858E` after the original `C7DC: MOV DPTR,#7E20; MOVX A,@DPTR; JNZ ...`. If modeled `XDATA7E20=00`, the original code reaches `858E` and PC `8593` writes `XDATA7CFC=01`. If `7E20=5A` or `FF`, original `C7E0 JNZ` bypasses the writer and reaches `C7F4`. No physical significance of these XDATA values is claimed.
- The original **`7686 JNB bit7D`** has two conditional native paths. Bit7D clear leads to **`7692 MOV DPTR,#7E20; 7695 MOV A,#05; 7697 MOVX @DPTR,A; 7698 MOV 68,#C7; 769B MOV 69,#DC`**. The unchanged CPU itself sets `XDATA7E20=05` and software pair `IRAM68/69=C7DC`. With bit7D set, the original instead clears that bit and installs `IRAM68/69=DEEC`, with **no** `7E20` write at all.
- Original computed callback dispatcher has its genuine next-instruction entry at **CPU PC `7CD0`**: `MOV 66,68; MOV 67,69; MOV R2,66; MOV R1,67; LCALL 5AE6` at `7CDA`. `5AEB` executes the original computed `JMP @A+DPTR`, selecting `C7DC` after the above original source pointer assignment. The real continuation/return address is **`7CDD`**. **PC `7CCF` is the final operand byte of the preceding, separate `7CCD:LCall 5AE6`**, not a qualified new instruction start. This is corrected explicitly in the new source/pins, avoiding a misleading synthetic entry claim.

This gives an exact software-level explanatory mechanism: **the original `7697` writes nonzero `05` to `7E20` while selecting the `C7DC` callback; when that original callback is executed it bypasses `858E`**. An independent, externally justified transition of the register to zero would be needed for the same callback to execute `858E`. We do **not** have a measured peripheral status, real clearing producer or real IRQ source to justify such a transition on physical silicon.

## Native results — independent boundaries, no hidden reset-to-caller claim

### A. Two real original direct parents

`emulator/tools/w2_aux_parent_ingress.py` starts the original native W2 CPU at either **explicitly selected** PC `4B91` or PC `C7DC` and executes the original instructions until `8594` (after the original `8593` source write, before unqualified `LCALL DED7`) or `C7F4` (nonzero guard bypass). The exact native stack bytes are checked: original LCALL from `4BAF` saves return PC `4BB2`, and original `C7E2` saves `C7E5`. Strict per-PC/address/direction/value XDATA admits only the original `3450,3487,3417,7E20,7CFC` accesses and all state snapshots replay exactly.

**44 source-original scenarios** across both W2 views: **36 original `8593` writes `7CFC=01`**, **8 real guarded bypasses**, 548 retired original instructions, 44 whole-CPU/bus exact replays. Two independent complete process reports byte-identical **SHA256 `dfc6eacaeb9393674cd8b88ea4fe8c3cdec3d230967a4a75eede3a61f0da7e70`**, matrix SHA256 `e6231829606abb0f200ef0291edad4c5e230d58daab8bb99d580a8fbb15faa4c`.

Separately, this tool performs **four true original reset-to-foreground prefixes** with the established finite `LoopBus` and `UartBoot` profile, reaching the second stock `7CDD` with natural original `IE84/6C6D=7F5D`: **164,776 original CPU steps**. Both original views, both startup profiles naturally execute CPU `7CD0` **twice each** (8 total) and its original `7CDA LCALL5AE6` twice each. No `7686`, `7692`, `7697`, `7698`, `4B91`, `4BAF`, `C7DC`, `C7E2`, `858E` or `8593` was seen in this **bounded prefix**. Crucially, `XDATA7E20` and `7CFC` were **not observed/known** in these reset profiles. Their values must not be inferred from the separately staged producer.

### B. Conditional original producer → original computed callback

`emulator/tools/w2_aux_producer_dispatch.py` deliberately starts the native CPU at `7686` to qualify original software bit7D branches. For bit7D clear, the original native CPU executes `7697:XDATA7E20=05` and native `IRAM68/69=C7DC`. It is stopped before the source's `RET`. **Only PC `7CD0`** is then explicitly selected as a synthetic scheduler boundary; **none** of PC/IRAM/SFR/stack/callback pointer bytes are altered during that boundary selection. Original `7CD0→7CDA→5AE6→C7DC` runs on that **same native CPU allocation** and reads the firmware's `7E20=05`, so it bypasses `858E`. 

An alternate case explicitly injects a **synthetic external clear of XDATA7E20** after the original software write and before this manually staged scheduler entry; it is recorded separately as an `event` in the strict XDATA ledger, never passed off as an original CPU instruction or measured hardware change. The original C7DC guard then takes `C7E2 LCALL 858E`, and original `8593` writes `XDATA7CFC=01`. The original CPU stack has two real nested return addresses `7CDD` and `C7E5`. When initial bit7D is explicitly set instead, original `7689` selects `DEEC`, not `C7DC`, and does not write `7E20`.

**24 source-original cases** across both views: **16 original `7E20=05` writes**, 16 real native C7DC callback entries after the manually staged original dispatcher, of which **8 no-clear bypass** and **8 explicitly modeled-clear original `858E/8593` executions**; 8 alternative `DEEC` pointer cases, 352 retired original instructions, 24 whole native CPU/XDATA replay matches. Two independent complete process reports byte-identical **SHA256 `65309b000c0a0f0f59592f39184f9403f3146e0d2c41b358b1542e6a112fd12f`**, matrix SHA256 `e2c44bb9e49a574aae90b2a577b976b03e96044264f26c2fc83dd309fd03c599`.

Four deliberately false original-native oracles **all rejected**: assuming guard `7E20=5A` enters `858E`; assuming `4B91` zero branch skips `3417` read; assuming original producer `7E20=05` automatically permits `858E`; assuming a separately modeled status clear cannot change original callback direction.

### Regression / reproducibility

Two completely separate process invocations per full matrix were `cmp` identical. **14 new fail-closed synthetic unittest groups** (original code anchor mutation, source branch ledger, strict PC/address/value traps, forged snapshot/event refusal, native call semantics), and entire suite **267/267 Python PASS**. Unchanged C native CPU **18/18 groups and 598,884 CPU step/trap checks PASS**, with all 256 opcode classifications. The native CPU library SHA256 remained `62635233a9e9c399aab6aef070616a570168d3a9e5dd9db70136cd909c633f13`.

```sh
python3 -B -m emulator.tools.build
python3 -B -m emulator.tools.w2_aux_parent_ingress <verified-private-original-zip> --out <new-private-parent-report-A>
python3 -B -m emulator.tools.w2_aux_parent_ingress <verified-private-original-zip> --out <new-private-parent-report-B>
cmp <new-private-parent-report-A> <new-private-parent-report-B>
python3 -B -m emulator.tools.w2_aux_producer_dispatch <verified-private-original-zip> --out <new-private-producer-A>
python3 -B -m emulator.tools.w2_aux_producer_dispatch <verified-private-original-zip> --out <new-private-producer-B>
cmp <new-private-producer-A> <new-private-producer-B>
python3 -B -m emulator.tools.w2_aux_parent_ingress <verified-private-original-zip> --out <unused-private-output> --wrong-guard-oracle # expected fail
python3 -B -m emulator.tools.w2_aux_parent_ingress <verified-private-original-zip> --out <unused-private-output> --wrong-parent-oracle # expected fail
python3 -B -m emulator.tools.w2_aux_producer_dispatch <verified-private-original-zip> --out <unused-private-output> --wrong-automatic-oracle # expected fail
python3 -B -m emulator.tools.w2_aux_producer_dispatch <verified-private-original-zip> --out <unused-private-output> --wrong-no-clear-oracle # expected fail
python3 -B -m unittest discover -s emulator/tests -q
cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic emulator/core/cpu.c emulator/tests/test_cpu.c -o emulator/build/test_cpu
emulator/build/test_cpu
```

## Next boundaries and ownership

**Confirmed exact original software:** direct `4BAF`, `C7E2` call edges to `858E`; native `4B91` and `C7DC` branches; original producer `7686/7692/7697/7698`; original instruction-aligned computed callback at `7CD0/7CDA/5AE6`, original stack and conditional hardware register *writes*.

**Not confirmed:** natural reset-to-`7686` or reset-to-`4B91/C7DC` predecessor, real origin of `IRAM bit7D`, genuine peripheral reset or physical transition `7E20=05→00`, nature of `7E20/7CFC` hardware acknowledgement, automatic IRQ/status propagation, or native hardware source that schedules callback C7DC. Both parent and scheduler stage boundaries are clearly manual fixture admissions. The two exact LCALL occurrences are a *lexical direct-reference inventory*, **not proof** that there are no indirect callers or ROM-level edges. Limited reset prefixes do not prove global nonreachability.

No claim of genuine physical USB/SATA interrupts, W1/W2 transport synchronization, ATA/UAS/BOT, safe flush/parking, hardware recovery, flashable firmware, target ABI/G0–G6/EQ/release readiness. F03/F05 and independent physical/safety gate blockers all remain open. Next EMU/DIAG/GHIDRA/W01 evidence priority: real producer and timing of `XDATA7E20` status clear (if any), natural parent of original `7686` and `4B91`, and hardware/ROM ownership of the callback scheduling and status registers, without inventing target evidence.
