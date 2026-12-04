# Phase 23J.3y — solve synthetic small-model link, measure actual stack, exact bus trace

W01 #1 / PR14; actual server checkout 545fd2f642801f2ed9ef6265773432dd569aa29f; same eight exact sources as J3x, no module changes, exact previous harness blob0609ec7eed6623308999f22e6dfdca439554b8ba verified. Current parent f868fbc2f6f24b85f11188123ffa69e4ab557466 advances only DIAG paths (7m/7n). Read current main AGENTS2db7a93 / WORKSTREAMS87a39a9 / operational brief e201a4a; reviewed EMU8dc676d (native UART synthetic composition), GHIDRA7974fa5 (actual Ghidra rollback/identity negative qualification), CLASSIC46c4bbc (F05 lifecycle contract; all blockers unchanged), W08d01be9e (modern uCsim0.8.15 in W08 own scratch, no cross-role access), DIAG current handoff. Owner expanded permission to use trusted persistent server; no private data needed or transferred for this checkpoint. Actual work via lowercase w01 orico-run --light/--heavy, own scratch only. No shared configuration, ATL, CI manual dispatch or physical operation.

## Actual compiler/simulator measurements

Prior J3x static-small combined link failed DSEG/OSEG. New --stack-auto builds move automatic variables and parameters into runtime stack; compile all modules consistently and use corresponding exact pinned stack-auto runtime libraries. No source semantic changes or ABI mixing.

| Model | CODE bytes incl harness/runtime | linker XRAM bytes | initial SP | maximum observed SP | peak delta | simulated ticks | instructions |
|---|---:|---:|---:|---:|---:|---:|---:|
| large static (J3x; additional state measurement) |15696|261|5E|82|36|17516712|846283|
| small stack-auto |16597|37|20|9B|123|14801184|778680|
| large stack-auto |17249|37|20|9C|124|34274592|2057359|

All three actual target runs reached _done breakpoint and marker57 00 02 66 FA AC E1 00. All614 assertions pass. Small stack-auto now links successfully with 37 bytes linker-allocated XRAM (224 fewer than static large, 85.8% reduction), CODE increases901 bytes, simulator ticks decrease15.5%. Tradeoff: peak stack delta grows36->123; stack starts lower so max SP grows82->9B. Actual maximum observed via s51 state, not inferred from link capacity. Remaining space to FF at observed peak100 bytes, not a proof of interrupt margin. Large stack-auto slower and larger in this fixture; no benefit here. No actual original memory allocation claimed.

## Exact ordered trace (new test)

New source target_trace23.c exact blob ab13a434e247b4e8d84b517311169431464ed5b3, extends same harness to log every byte of logical callback trace in synthetic flat memory9000..DFFF. Four bytes/event: R/W tag, address high/low, data. Explicit length and overflow flag atF008..A. Host writes trace.bin; target writes synthetic memory; compare full binary in Python, not merely digest. Host GCC614/0/faace100; instrumented SDCC small-stack-auto614/0/faace100, marker57 00 02 66 FA AC E1 00 and length10 10 overflow00. Actual dump: all4112 bytes/1028 events byte-identical; SHA256 c6310194fa418e1fe4509eb2a88d0b0053727d318e40030911134045678b7982. Target stop033B,actual ticks18355284,959672 instructions, maxSP9B. Link reports16722 CODE and40 XRAM bytes. Trace buffer reserved20480 bytes, not part of linker reported40; never treat it as available on real controller. Previous target mutant remains historical, not rerun here. Current checks compare actual execution of same semantic source compiled with two different compilers/architectures, not independent original equivalence, real MMIO timing, IRQ, complete scheduler or mask ROM ABI. Full event digest trace proves bounded equality in this fixture; no firmware or hardware.

## Reproduction

Use actual installed pinned SDCC4.5.0 #15242, s51 0.6.4 (not W08 private scratch modern simulator), GCC13.3.0, Python3.12.3. Within approved runner and fresh role scratch copy J3x target_smoke23.c to harness.c, verify exact blob, set d to absolute phase22 source directory. J3x report pins all eight modules. For each model small/large in separate directory:
```sh
p="$ORICO_LAB_ROOT/toolchains/sdcc-4.5.0/usr/bin/sdcc"
base="$ORICO_LAB_ROOT/toolchains/sdcc-4.5.0/usr/share/sdcc"
for f in "$d"/jm_w2_response*.c "$d"/jm_w2_context_publish23.c "$d"/jm_w2_discovery_query23.c ../harness.c; do
 "$p" -mmcs51 --model-"$model" --stack-auto --std-c11 --opt-code-size --nostdinc -I"$base/include/mcs51" -I"$base/include" -c "$f" -o "$(basename "$f" .c).rel"
done
"$p" -mmcs51 --model-"$model" --stack-auto --nostdlib -L"$base/lib/$model-stack-auto" --xram-loc 0x8000 --xram-size 0x6000 --iram-size 256 harness.rel jm_w2*.rel -lmcs51 -llibsdcc -llibint -lliblong -o harness.ihx
addr=$(awk '/_done /{print $2;exit}' harness.map)
printf 'break 0x%s\nrun\nstate\ndump xram 0xf000 0xf007\nquit\n' "$addr" | timeout 30 s51 -t C52 -b -c - harness.ihx
```
For exact trace copy target_trace23.c as trace_harness.c and build GCC with eight sources as J3x. Run from scratch to produce trace.bin. Compile trace_harness.c with same small-stack-auto options and link only its REL + existing eight small-stack-auto RELs. Use same link args, breakpoint from map. Dump F000..F00A and9000..A00F (4112 bytes), 8 bytes per row. Require actual done breakpoint, marker57 00 02 66 FA AC E1 00 10 10 00, contiguous dump addresses and byte equality against host trace.bin. Parser code from actual executed comparison in target_trace_compare23.py (extracted into standalone equivalent script, not separately executed). Report and JSON retain exact hashes and counts; binaries remain scratch only.

## Next
Use selected memory model only as synthetic baseline. Reduce stack footprint via explicit compact scratch/ABI design and separate independent original replay; cannot simply move 123 bytes of stack into original without verified IRAM ownership and IRQ/ROM boundaries. AEA8/7F5D original reconstruction still pending. No release approval, no closure of F03/F05.
