# W1 callback pair ordering audit — 2026-12-03

W07 #20 / PR21, parent ee4cd3cc0c40d2b89c45b89f676be05c4a53d3c9. Current main af824d57fcc004bfb7fdcfd5e55e2f842b1e840e. W01/DIAG 25008a3dfa9b906d447ce8c620d732aa5cfc1b40 (Phase23J.3g, REPORT_ROM_EDGES.md blob164b06e41ec885eff96610524684e105e9816aaa), W05 4c5058ef1eccf5764f9314de63f5e0ae6b2ea34c scheduler/IDENTIFY ownership, W08 b216c487bacf16ff210628dc8c9d330964755ab9 W08.22, emulator e169e549c6bf8d44cfef9cc3c2c9e79eb56805dd third config reviewed. W05 W2 shared software continuation stack is distinct from these W1 SFR pairs. No causal link inferred.

## Compute and evidence policy

Local ChatGPT Python only, no ATL calls or lifecycle actions. Owner-local Phase16 archive SHA256 1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998 and backup ZIP81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311. Verified both full raw images/header, decoded both original W1 blocks with published W01 codec and inner checks, both logical code hashes, every archived Phase13 lossless classification row against original bytes and coverage. Initial compact codec implementation had reversed permutation direction; inner checksum correctly rejected it, corrected before two final successful identical runs. Prior head ee4cd3c existing Offline research checks run47083555556 success; existing workflow only syntax/synthetic/guard/coordination tests for this branch. No new workflows, heavy CI dispatch or original inputs uploaded.

## Actual bounded model

Reproduces DIAG inventory of 112 immediate high-then-low SFR writers A3/A2 and B3/B2, 11 exact low-then-high reader prefixes ending CLR A; JMP @A+DPTR. All literal writer targets classified same-view instruction starts. For each same-pair old literal target, each actual new writer site, each compatible consumer and each of six order-preserving interleavings of two writes and two reads, execute those original MOV operands in a minimal byte-state model and check against an independent algebraic oracle. Serial schedules yield old/new only. Four interleavings produce new high + old low, which may coincide with either original target; only different-from-both counted mixed. Stop before actual JMP, no target-body execution, no interrupt or concurrency model.

| logical W1 bank | writers | consumers | pair+target combinations | scenarios | distinct-from-both | into instruction interiors | classified noncode | outside logical CODE | instruction starts |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
|0|81|7|58|48546|30752|14972|612|32|15136|
|1|31|4|20|3840|2220|1128|160|0|932|

1341/144 unique mixed logical addresses, 686/82 not classified instruction starts (including noncode, interiors, out-of-range). Counts are matrix cases, not occurrence probabilities, nor proof that any producer/consumer pair can actually interleave. Even an instruction-start result is not necessarily a correct callback. Outside view is unknown, not proof Mask ROM. Four mixed schedules include contiguous producer between reads, contiguous consumer between writes, and two alternating schedules; only actual call/IRQ arbitration can qualify them. Need verify EA guards, IRQ priority/nesting, context ownership, handover/physical view, interrupt preservation of DPTR, and whether hardware can mutate pairs. No proposed firmware edits.

11 synthetic checks (6 schedules,3 invalid inputs,2 classification tests) PASS. Two actual local runs exit0, byte-identical compact aggregate report SHA256 fc7664621eb1c5fb75365dd363e9bf6101e963d7a656dd39e8f9c41904449de1. Source SHA256 56ff26da86146e7b0346367700188117b9e4955275b958364e337ad5336df9a6, expected Git blob 2be9f9f827c812e7a9206da44eadbd7b9482ad72. Ghidra/native/physical scheduling replay NOT RUN; this is a bounded local instruction-prefix order model with explicit schedules. No raw image, full listings or private diagnostics committed.

    python3 w1_callback_interleave.py --selftest
    python3 w1_callback_interleave.py PRIVATE_PHASE16.zip PRIVATE_BACKUP.zip

Next inspect actual caller/interrupt guards and bounded nested ABI. Ghidra-specific original tests require owner-local Ghidra installation or coordinated private-input environment; never put originals into Actions. Existing synthetic checks may use existing CI. No hardware/firmware, lifecycle, sibling, merge or release actions.
