# Phase 24S — joint target execution of the IRQ-gate/descriptor C source set

W01 Issue#1 PR14; previous original-dependent checkpoint 24Q/R technical e74cc4b8474f59edc3b0e91dd4e47cccf4205dae. Six pinned source-only exact C files (five semantic modules + harness) assembled inside assigned persistent role scratch with exact Git blob identity checks. No owner-local original transfer. Simulator uses a virtual 65536-byte XDATA array under GCC and isolated s51 C52 external memory; no real peripheral/MMIO controller. No hardware/device operations.

## Connected source-only execution

Target harness target_irq24s.c connects actual W01 semantic C modules: jm_w2_nested_descriptor24.c (24N), jm_w2_long_submit24.c (24O), jm_w2_d4b3_gate24.c (24P), jm_w2_irq_completion24.c (24Q), jm_w2_d4c7_effect24.c (24R). Twelve selected cases (both port fixtures x prelatched/nonlatched x three snapshots including deliberately inconsistent), with 258 assertions and 672 ordered reads/writes recorded as four-byte events (kind/address/value). Includes descriptor copies, command write staging, IE/E8 state-save, mask and restore, header, mapped context and separate D4C7 four-write sequence. The harness directly sets semantic state fields: **does not execute original firmware** and **does not operate real SFR/IRQ/peripheral**.

GCC host exit0, marker57 00 01 02 0A 80 00 (258 checks/2688 trace bytes/no overflow); trace SHA256 847242dd361152028be36689560334d9eda648923c11927b026a54c1a0b91ef2. Two real SDCC4.5.0 #15242 static joint links and s51 0.6.4 C52 executions:
- small-static CODE2834 bytes, linker allocated XRAM16 bytes, initial SP20, measured maxSP37, delta23; 120961 executed s51 instructions, 2406648 ticks; IHX SHA256 211a33e75b74c9b45d2f408aeda8fc37a39736ffffcba391d838428239454a89
- large-static CODE3029 bytes, linker allocated XRAM57 bytes, initial SP20, measured maxSP35, delta21; 211794 executed s51 instructions, 4323960 ticks; IHX SHA256 835f0633ede4d321e370bef27a9001e70801b09251ecbdb9b1a4bae2e8d752e7

Both target markers and **all 2688 bytes/672 events** match host byte for byte using target_irq24s_compare.py. Full fixture address traces need not be committed; deterministic tests and hashes allow reproduction. A scratch-only wrong DC55 E8=3 semantic C variant in actual small-static target was detected by harness error5 marker57 05 01 02 0A 80 00, comparator rejected; mutant IHX SHA256 ad4fa4724677bed5db410455ad77ae2976f5e68534e6dedd180221e90c0fbf34. Canonical code unaffected.

## Validation correction

Initial harness used a static non-exported done() and the s51 breakpoint command resolved an empty symbol, accidentally running into an infinite loop (timeout124). Corrected to globally visible done(), rebuilt and verified the explicit breakpoint and full trace. No earlier timeout counted as pass. Another intermediate compile of the two new modules used a shell variable that collapsed two output names to _.rel; reran all four independently with explicitly named objects, as documented in REPORT_24QR.md.

## Reproduction

Use an approved isolated scratch, retrieve the five exact semantic C sources from pinned W01 Git history and target_irq24s.c. GCC strict host compile:
```sh
gcc -std=c11 -O2 -Wall -Wextra -Werror -Wno-misleading-indentation target_irq24s.c jm_w2*.c -o harness
./harness
```
For SDCC use model-small or model-large, --std-c11 --opt-code-size --nostdinc, pinned include/mcs51 and include, compile each C separately; link with pinned model-specific lib mcs51/sdcc/int/long using --nostdlib --xram-loc 0x8000 --xram-size 0x1000 --iram-size 256. In s51 use _done breakpoint from harness.map, dump XRAM F000..F006 and9000..(9000+trace length-1), run target_irq24s_compare.py trace.bin run.log. Exact build options and owner-local test evidence retained in this checkpoint/earlier source files.

Only isolated composition. Linker XRAM statistics exclude whole synthetic virtual memory regions0..7FFF,9xxx trace and Fxxx status; real code/stack usage, interrupts, ROM/ABI, ownership, USB/DMA completion and silicon have **not** been qualified. This is not a full firmware build or release candidate. Existing F03/F05 and export holds remain. Next investigate natural D4B3/D724 ownership and D4C7 dynamic callers, first original selected IRQ/host event provenance with DIAG/EMU/GHIDRA; avoid repeating equivalent source-only target matrices.
