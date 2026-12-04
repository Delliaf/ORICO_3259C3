# EMU E4A — same native W2 reset CPU: auxiliary 7CFC ISR + explicit double IRQ / ACK hypotheses

**2026-12-04 — EMU issue #15, PR #16, coordination #17.** Original ORICO 3259C3 JMS561U stock baseline `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`. Owner-private source ZIP is verified unchanged in EMU server scratch. No firmware patch, exported firmware, physical operation or production-drive command was created.

## Why this is a new region

The preceding E4A single-CPU study [E4A_W2_SINGLE_CPU_IRQ.md](E4A_W2_SINGLE_CPU_IRQ.md) traversed **one original CPU allocation** from native PC0000, natural firmware `8663 SETB EA` and `IE04→84`, through an explicitly requested virtual vector43, original ISR `8721`, original `RETI` `87A3` and original `7CDD→5AE6→7F5D→D903`. It only supplied virtual `XDATA7CFC=00`, so it could not exercise the auxiliary ISR's second read/write path or compare two model-pending IRQs on the same original reset CPU.

This iteration extends that exact source and builds on **DIAG.8z original-code verification**, including its `original_irq_aux_8z.py`, `original_irq_two_pass_8z.py` and distinct staged `original_aux_source_irq_8z.py` experiments. It makes no claim to supersede the DIAG evidence on source semantics or on real silicon.

New `emulator/tools/w2_same_cpu_irq_aux_ack.py` starts each *unchanged* W2 CODE view at real original PC0000 under the already-pinned `LoopBus` and `UartBoot` finite startup observations. No host reset of CPU IRAM, SFR, SP, IE, PC, callback pointers or manually selected ISR PC occurs. First original callback enters `7CDD` with `IE04/6C6D=8618`. Original `8663:D2 AF` sets EA and the next natural `7CDD` has `IE84/6C6D=7F5D`. Only then the explicit bounded virtual vector43 binding is installed, verifying full CPU state unchanged.

The only newly supplied values are **virtual** `7CE0` status, `7CD0=00` metadata, `7CD4=03` data, and `7CFC` auxiliary status. They were **not** observed on the user's actual controller. There are two independent explicit XDATA write models:
- **ordinary**: original `MOVX` write replaces the byte;
- **W1C counterfactual**: original `MOVX` write clears the bits set in the *written value* in the modeled byte.

They affect `XDATA7CE0` and `XDATA7CFC` independently; both original CPU **instruction sequences are identical** under either model. Both models are hypothetical. Neither reflects known JMS561U silicon ACK behavior, and neither itself produces an IRQ.

## New original machine-code paths

The ISR sequence `877E: MOV DPTR,#7CFC; MOVX A,@DPTR; JZ ...` includes **additional exact** `8784` read of the same original `7CFC` when the byte is nonzero. When bit0 is set, original `878A:MOVX @DPTR,A` writes literal `01`. Under ordinary semantics a synthetic initial `03` becomes `01`; under W1C counterfactual it becomes `02`. Exact source-only tests refuse unknown PC, read/write direction, XDATA address and invalid byte; the overlay snapshot history reconstructs effects using the selected model.

After the auxiliary write, original program tests `IRAM34==03` and `IRAM47==0E`. Only then original `8795:C2 7D D2 7C D2 75` clears software bit `7D` and sets bits `7C` and `75`. In the **actual original reset-derived** state of the two tested foreground startup profiles, the first observed native `IRAM34` and `IRAM47` are both `00`, so this flag triplet should **not** be presented as changing in this continuous-reset experiment even when the ISR accesses `7CFC`. DIAG.8z's separately seeded `IRAM34=03/IRAM47=0E` tests demonstrate the original conditional branch independently but do not prove a natural producer in these reset profiles.

The original W2 `858E:90 7C FC 74 01 F0` software writer `PC8593` is pinned as byte-identical across both original views, as established by DIAG.8z; however **PC858E is not staged, visited or claimed to be naturally reachable** here. Establishing normal predecessor to this writer remains a separate high-priority frontier.

At the first `7CDD`, the test supplies an explicitly selected `synthetic-vector43` IRQ. The original `0043→8721`, ISR and `87A3:RETI` execute and return to the same PC. The test only submits a **second** explicit request if *its own selected virtual status model* contains residual `7CE0` bits. For synthetic `7CE0=11`, the original first ISR acts on bit0 and writes `01,00`; the ordinary model leaves status `00`, while the W1C counterfactual leaves `10`. When explicitly requested again, the second original ISR acts on bit4 and leaves `00`. **No actual silicon level-trigger/reassertion event is proven.** After one or two original RETIs, original `7CDD/5AE6/7F5D` runs to its explicitly pinned finite frontier, optionally through original `D903` when `35B2` was produced by the ISR.

## Reproducible tests / evidence

Use private original ZIP and native ABI15 CPU under the trusted EMU server:

```sh
python3 -B -m emulator.tools.build
python3 -B -m emulator.tools.w2_same_cpu_irq_aux_ack <verified-original-private-zip> --out <new-private-file-a>
python3 -B -m emulator.tools.w2_same_cpu_irq_aux_ack <verified-original-private-zip> --out <new-private-file-b>
cmp <new-private-file-a> <new-private-file-b>
python3 -B -m unittest discover -s emulator/tests -q
cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic emulator/core/cpu.c emulator/tests/test_cpu.c -o emulator/build/test_cpu
emulator/build/test_cpu
```

The finite original native matrix has 2 logical CODE views ×2 prior startup profiles ×2 IRQ status bytes `01,11` ×3 virtual auxiliary values `00,01,03` ×2 status write semantics ×2 auxiliary write semantics. Every case is a **fresh original CPU reset**, and the later virtual requests do not create an alternate CPU session or transplant native state. Each case additionally verifies exact complete native CPU/IRQ and dual-ledger XDATA snapshot replay. The full original trace reports remain in *owner-private scratch*, and GitHub stores only source code, source-only tests, bounded aggregate JSON, RESULT and provenance SHA256.

The first complete native-original run covered **96 fresh original reset CPUs**, with **96 exact native CPU+IRQ+dual-XDATA snapshot replays**. It retired **3,954,624 original boot instructions** and **8,000 original ISR/foreground instructions**, completed **120 original native RETI** (24 explicitly re-requested second IRQs, only when virtual `7CE0` W1C left status `10` after input `11`), performed **72 original writes to XDATA7CFC**, entered **D903 in 96 cases**, and recorded **1,876 exact-site XDATA overlay accesses**. Both original W2 CODE views agreed by matched case.

The software-bit triplet changed in **0 of 96**: the original reset-derived IRAM34/47 bytes were **00/00 in every case**, so original `8795` flag update was never admitted. The first complete private JSON result SHA256 is `3361f1f977d4d4cc6dbd1e2dee9f11a7c97e69feed71071d325b6ed38f6efeb7`; case matrix SHA256 `0418a3ca4da782212fa636e370fc9a1f04b96fa9fdcd03bce551c4144eb3de4a`. A **second independently launched complete native process** produced a byte-identical 130,097-byte JSON report, same SHA256 `3361f1f977d4d4cc6dbd1e2dee9f11a7c97e69feed71071d325b6ed38f6efeb7`. Source-only and complete regression results: **253/253 Python unittest PASS (31.768 seconds)**, unchanged **18/18 C CPU groups / 598,884 native step/trap checks PASS**, 256 opcode classifications. The previous original single-IRQ legacy scenario was independently replayed after the extension and reproduced the exact historical native row and frontier `7FD0`; CPU library SHA256 remained `62635233a9e9c399aab6aef070616a570168d3a9e5dd9db70136cd909c633f13`.

## Evidence boundaries

The new results prove original **software behavior conditional on explicitly selected virtual inputs**. They do not prove:
- source, timing, acknowledgement, IRQ vector binding or priority of an actual JMS561U interrupt;
- real `7CE0` or `7CFC` physical semantics; W1C is explicitly counterfactual;
- normal caller admission to original `PC858E`, or any physical relation between the distinct `XDATA7CFC`, `7CE0`, `7058` or `000F` status registers;
- actual W1↔W2 peripheral transfers, USB/UAS/SATA/ATA DMA, lossless disk writes, HDD head parking or firmware flashability.

Original baseline unchanged, no physical operations, no F03/F05 findings or G0–G6/EQ/release/test qualification gates closed. Coordinate any real ISR producer and `PC858E` call provenance with DIAG/W01/GHIDRA; continue the true W1/W2 integration and real-MMIO research in follow-on EMU work.
