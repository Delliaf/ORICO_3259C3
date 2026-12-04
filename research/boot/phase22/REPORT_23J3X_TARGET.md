# Phase 23J.3x — source-only eight-module target smoke and memory-model boundary

W01, existing #1/PR14. Tested detached checkout 545fd2f642801f2ed9ef6265773432dd569aa29f; publication parent 630dbdd0cd77f2c0505bc0e7f7bbf8203a580cc6 advances only DIAG files (7l power-report offline tests). W01 source/HANDOFF unchanged; all eight input Git blobs rechecked against publication parent. Read ADR-0003 AGENTS/role/current brief, LEAD #17 comment7380355966, INT CARRY-CONTRACT at f42456a719d4737c8c94ae1bedfd04928ecb294b, INFRA TASK-17-006 and parallel execution at 5fe0bd83f078b87172073d704543d10afa513d3c / #17 comment7385763224. Reviewed current EMU fa91e34c11c5736a92b69d5e088dd8032ccd0ac3 (pending-event retry reference, native original not qualified), GHIDRA 89c5fb6f2e01e77ae4843e5ecdb3c517fc4d6a15 (actual API rollback failure remains scoped), CLASSIC 46c4bbc90d59c324648a69b79e4d373b7407a654 (F05 blockers remain), W08 981c6cbc454f03fcb9bb526ab9ed8182e044f0b5, DIAG7k and concurrent7l. No repeated seven INFRA registered-module builds or old RPM policy suite; this is a different set and new composition.

## Actual persistent compute
Termalin host owner-authorized; runner role is lowercase w01 (uppercase W01 returned exit64 unknown role). Lowercase runner worked, executed as orico-lab in assigned worktree. HEAD matched sampled pin. 19 historical tracked CSV end-of-line-only differences already documented by INFRA, not reset or edited. All compilation and simulator commands used `orico-run --heavy w01`; inspection `--light`. Isolated role scratch; no changes to shared config, other checkouts or locks. No ATL, CI manual dispatch or proprietary input transfer. Exact pinned SDCC4.5.0 #15242, GCC13.3.0 (INFRA host pin), s51 0.6.4; not modern uCsim0.8.15.

## Results
Eight separate modules compiled in model-small: six response modules + context publication + discovery query. All exit0, no compiler warnings; exact source and text REL byte counts/hash in target_smoke23.json. REL is text object length, not deployed machine-code length. Source files unchanged. Host synthetic harness has 614 assertions: all256 query selectors, twelve response chains (both directions, including rejection, delayed timeout, success/resume, paired-route selection and state3 timeout), one/two context publication. Ordered logical read/write address+value FNV-1a32 digest faace100, error0. Initial harness token 0x4cfe+k rejected by GCC; fixed whitespace in final exact harness blob 0609ec7eed6623308999f22e6dfdca439554b8ba.

First default small link used both 4.5.0 and system4.2 library search paths and failed. Attempt to disable default libraries without explicit -l also failed undefined runtime symbols. Corrected link explicitly uses --nostdlib -L<pinned>/lib/small -lmcs51 -llibsdcc -llibint -lliblong. It still fails exit1: internal RAM contiguous DSEG59 and OSEG16/15/11/3/4 byte allocations. Thus compile-per-module does not establish joint small-model feasibility. This is a genuine synthetic-composition allocation result, not a proof all possible implementations cannot fit.

Recompiled all eight and harness in model-large with explicit pinned include paths and linked with only pinned large libraries. Exit0, no warnings. Linker reports 15,696 ROM bytes total (includes harness/startup/library overhead), external RAM 261 bytes at8000..8104, stack start5F (161 bytes available; actual peak NOT measured). **These are synthetic allocations, NOT original free RAM/CODE placement.** Exact IHX SHA256 b59f2507ed34b0e188d94117a740f1388e0cb2534a8c97fd5f7565e2f7ee7a2d (image remains scratch only). Actual s51 C52 simulation from reset to breakpoint at done PC0319: 17,516,712 ticks, marker57 00 02 66 FA AC E1 00, 614 checks, error0, identical logical trace digest as GCC. Digest is a bounded comparison, not exact trace equality, and both use same semantic C source; no new original differential. Negative control changes only query index2 selector from02 to03 in scratch copy, recompile/link same settings, actual s51 stops at done with marker57 03 02 66 EF EA 0B 93 (failure ID3, 614 assertions, 17,516,880 ticks); expected failure detected. No tested module modified.

## Reproduction (source only)
Run commands within role runner on source-only checkout containing the pinned modules and target_smoke23.c. Use fresh role scratch, not a shared worktree build directory. This recipe is a transcription of executed commands, not a separately tested automation script. Copy only harness to scratch as harness.c. From scratch:
```sh
# d = absolute research/boot/phase22 directory; p/base = pinned compiler/share paths.
p="$ORICO_LAB_ROOT/toolchains/sdcc-4.5.0/usr/bin/sdcc"
base="$ORICO_LAB_ROOT/toolchains/sdcc-4.5.0/usr/share/sdcc"
gcc -std=c11 -O2 -Wall -Wextra -Werror -Wno-misleading-indentation harness.c "$d"/jm_w2_response*.c "$d"/jm_w2_context_publish23.c "$d"/jm_w2_discovery_query23.c -o host
./host
# Small compile then explicitly pinned link (expected exit1):
for f in "$d"/jm_w2_response*.c "$d"/jm_w2_context_publish23.c "$d"/jm_w2_discovery_query23.c harness.c; do
  "$p" -mmcs51 --model-small --std-c11 --opt-code-size -c "$f" -o "$(basename "$f" .c).rel"
done
"$p" -mmcs51 --model-small --nostdlib -L"$base/lib/small" --xram-loc 0x8000 --xram-size 0x6000 --iram-size 256 harness.rel jm_w2*.rel -lmcs51 -llibsdcc -llibint -lliblong -o small-pinned/harness.ihx
# For large: make separate fresh directory, copy harness.c, cd there:
for f in "$d"/jm_w2_response*.c "$d"/jm_w2_context_publish23.c "$d"/jm_w2_discovery_query23.c harness.c; do
  "$p" -mmcs51 --model-large --std-c11 --opt-code-size --nostdinc -I"$base/include/mcs51" -I"$base/include" -c "$f" -o "$(basename "$f" .c).rel"
done
"$p" -mmcs51 --model-large --nostdlib -L"$base/lib/large" --xram-loc 0x8000 --xram-size 0x6000 --iram-size 256 harness.rel jm_w2*.rel -lmcs51 -llibsdcc -llibint -lliblong -o harness.ihx
addr=$(awk '/_done /{print $2;exit}' harness.map)
printf 'break 0x%s\nrun\ndump xram 0xf000 0xf007\nquit\n' "$addr" | timeout 30 s51 -t C52 -b -c - harness.ihx
# Require stop at done and marker 57 00 02 66 fa ac e1 00, not just simulator exit0.
```
For negative copy only jm_w2_discovery_query23.c, sed 's/i==2?2:0x21/i==2?3:0x21/', compile as same-named REL in separate negative scratch, link replacing exactly that REL; require done breakpoint + marker57 03 02 66 ef ea 0b 93. No original, no hardware, do not flash any generated artifact.

## Limits and next step
Source-only target execution advances compiler/link/run feasibility for this *synthetic harness*, not original ABI, real port mapping, SRAM capacity/placement, IRQ, DMA, full original boot or firmware G3–G6. Compiler output and simulator do not guarantee faithful asynchronous behavior. No release promotion, no actual image exported. F03/F05 formal blockers unchanged. Next optimize actual integration boundary (shared ABI/context, caller scratch/overlay analysis), pursue original AEA8/7F5D only with owner-local inputs, use persistent lab for permitted source-only tests. Separate qualification of target placement/stack and independently compare to original when authorized; no global wait.
