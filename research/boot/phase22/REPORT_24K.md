# Phase 24K — joint target composition of six SCSI control modules

W01 #1 / PR14; source checkpoint e7840dada2e868280cd4f378c91e51970565ecc8, publication parent f660cab30df64c6f1ee2ca098427a97609d337bb (DIAG8L only since source checkpoint). Prior 24I/J preserved. Actual source-only work through persistent lab role w01, pinned source blobs verified after transfer into assigned scratch; original images and private diagnostics not needed/transferred. Current peer handoffs reviewed: DIAG8L, EMU virtual power oracle (no original handover/timer proof), GHIDRA startup/scheduler region expansion, CLASSIC EQ0 paper scope, W08.40. No gate/role changes.

## Actual execution
All six modules unchanged: {"jm_w2_ingress24.c":"5cfa839835f9964ab95861321794587c60e2a96a","jm_w2_inquiry24.c":"d2a41800e9f2d35205c09471d22f3f1dbbf9fb6b","jm_w2_foreground24.c":"09b62c06a119bda9b7c3682829680be9ea329016","jm_w2_status24.c":"67da625465dc6a0dc9e539abe9a8b4d6479dde99","jm_w2_status_wait24.c":"2d55b1cae3e5213444875fbfd4375f56089e1dad","jm_w2_queue_admission24.c":"c424d322814ab9c50aad877e2c275f90a42a2463"}. New isolated harness and exact trace parser verified source hashes. Eight cases: both transport-direction fixtures, accepted nonzero and zero allocation, flags rejection and out-of-range logical index, direct/queued normal admission; nonzero data routes stop at their boundary. Zero-length/error routes execute status readiness withheld, status gate withheld, busy wait then ready, follow-up wait/ready, idle/deferred/return and next admission. Explicit fixture events; no full original dispatcher or physical device. Synthetic CODE reader is deterministic, not original. Checks include logical/mapped context, slot state, ring cursor, lengths, error/status/sense, header tag, readiness state and next admission. GCC host 172/172, no trace overflow. Actual target small/large, static/stack-auto all four 172/172; full ordered 19384-byte trace (4846 four-byte events: read/write/synthetic code read tag, address, value) matches host exactly, SHA256 ac9e57262c773218eee295ff8dfeb8045cf45d5d496803f12ffd711162e0a25b. Parser rerun on all four actual dumps. Scratch-only wrong mapped index mutant in small-static actual target detected error id3; parser rejected negative output. No change to canonical modules or firmware.

| Model | CODE bytes incl harness/runtime | linker XRAM bytes | initial SP | observed max SP | peak delta | simulator ticks |
|---|---:|---:|---:|---:|---:|---:|
| small static |8996|48|37|54|29|149617128|
| large static |9790|129|20|3B|27|301363296|
| small stack-auto |10159|48|20|55|53|186225564|
| large stack-auto |10288|48|20|55|53|186240708|

SP columns hexadecimal except delta. Small static wins CODE/XRAM comparison for this composition, unlike earlier eight-module J3x which did not link small-static. Its link map reports no spare static internal RAM outside stack. Large static uses least observed stack delta but allocates 81 more XRAM bytes. No inference of actual firmware footprint, real stack/IRQ margin or speed: simulator time dominated partly by synthetic memory clearing and instrumentation. Trace reserved 24576 bytes at9000..EFFF and simulated data region0..7FFF excluded from linker totals. Synthetic link XRAM8000..8FFF; no real target layout claim. The four images remain scratch-only, hashes in JSON.

## Reproduce
Use fresh assigned scratch, copy six exact source modules and target_compose24k.c as harness.c, plus parser. On the approved pinned runner:
```sh
gcc -std=c11 -O2 -Wall -Wextra -Werror -Wno-misleading-indentation harness.c jm_w2*.c -o harness
./harness
p="$ORICO_LAB_ROOT/toolchains/sdcc-4.5.0/usr/bin/sdcc"
base="$ORICO_LAB_ROOT/toolchains/sdcc-4.5.0/usr/share/sdcc"
# Use separate build directory per mode; model=small or large, stack empty or --stack-auto.
# libmodel=model for static; model-stack-auto for stack-auto.
for f in ../harness.c ../jm_w2*.c; do
 "$p" -mmcs51 --model-"$model" $stack --std-c11 --opt-code-size --nostdinc -I"$base/include/mcs51" -I"$base/include" -c "$f" -o "$(basename "$f" .c).rel"
done
"$p" -mmcs51 --model-"$model" $stack --nostdlib -L"$base/lib/$libmodel" --xram-loc 0x8000 --xram-size 0x1000 --iram-size 256 harness.rel jm_w2*.rel -lmcs51 -llibsdcc -llibint -lliblong -o harness.ihx
addr=$(awk '/_done /{print $2;exit}' harness.map)
end=$(printf '%x' $((0x9000+$(wc -c < ../trace.bin)-1)))
printf 'break 0x%s\nrun\nstate\ndump xram 0xf000 0xf006\ndump xram 0x9000 0x%s 8\nquit\n' "$addr" "$end" | timeout 40 s51 -t C52 -b -c - harness.ihx >run.log
python3 ../target_compose24k_compare.py ../trace.bin run.log
```
For the negative, use a separate scratch build with an incorrect mapping in the ingress source only; expected first error3 and nonzero marker. Actual tests above already executed. No raw image, live operation, release, actual ABI/IRQ/DMA proof, independent original native replay or formal blocker closure. Next original data route semantics and remaining response handling; keep actual queue event/ownership distinct from fixture. 
