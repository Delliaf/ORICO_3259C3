# Phase 24N — W2 D228 indirect response and 673B descriptor prefix

W01 Issue #1 PR #14. Previous technical W01 checkpoint Phase24L-M commit cc0aefeff485e3b943572bdc0aa0c65bb2a73d58; tested branch dependency dcf78236961cbf23ae5e1b35f211e98ca766fcb3. Publication parent def49927dad6c964cd1bf14d55f196cf051efa0e includes intervening DIAG8Q-only updates; W01 HANDOFF and resume unchanged. Current main AGENTS2db7a93c632ae4f6325af54063a9e2fefbe615d1 and WORKSTREAMS87a39a91ec1b94c2727b8e35d051427306e352ab checked. Read recent DIAG8Q native original callback dispatch (not physical link), EMU native callback work, GHIDRA original coverage, CLASSIC and W08 handoffs. No source ownership change.

## Original instruction-level observation

W2 CODE 0xD228 copies IRAM54/55 response pointer into IRAM52/53, loads R2/R1, calls 0x5AE6, which jumps indirectly at the selected response pointer; upon return, if IRAM bit0x11 (IRAM22 bit1) is clear it schedules IRAM5C/5D = 0xA58D, otherwise preserves the existing foreground pointer. This is not a generic callback compiler ABI; the tested semantic C supports only three **original real-code short callback bodies**, 0x673A (RET), 0xD252 (SETB C/RET), 0xD297 (CLR C/RET). Other callback targets deliberately rejected by semantic C. No claim these are genuine connected live command callbacks or that a transfer has completed.

W2 CODE0x673B tests IRAM bit0x02 (IRAM20 bit2). Clear branch uses original 0xAB00 MOVX copy helper to move four bytes from XDATA4C07..4C0A to XDATA6318..631B, stop before0x674B. Set branch copies the same source to XDATA638C..638F first, then to XDATA6318..631B, stop before0x67B5. Original 0xAB00 preserves EA while switching DPS and returns via stacked PC. Semantic C matches exact read/write sequence and destination contents, and test asserts SP/IE/DPS/DPTR at both stop boundaries. No completion of 0x673B body beyond those stop PCs, no real FIS/DMA or transport.

## Differential proof / connected sessions

Source: jm_w2_nested_descriptor24.c and two exact Python tests, generated-reference W2 lift. Both Flash backups SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f; generated lift SHA256 449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463 checked by both scripts on every run. No raw image or generated original C uploaded.

Isolated 384 cases (192 indirect dispatch,96 one-copy,96 two-copy), 15200 translated instruction steps,1152 reads/1152 writes, both W2 views and four PSW register-bank selections, IE enabled/disabled, selected carry inputs/short original return bodies and source patterns; both Flash backups give identical JSON SHA256 5f62fcb8fdf78119d3bdfbf2ecc6a9ab8bdf27bf16cf02b50a30a777b20f1fe9.

Connected 512 same-CPU sessions from existing original7FF5/CC0F/9530 data preparation into actual0xD228/0x673B without resetting IRAM/SFR/XDATA between callback turns:256 indirect length modes,128 primary and128 secondary descriptor paths. 1536 callback segments,155776 generated-reference instruction steps,9728 reads/10752 writes; both backups give identical JSON SHA256 faa96689e84ad10d7c1cce36df03f48721d29b528c49efb2b4d55b8c493bf838. Exact ordered XDATA address/value traces and selected CPU state compared to independent semantic C; unknown reads fail.

Two separate scratch-only negative controls were actually executed and rejected (exit1): inverted IRAM22 bit1 condition, and redirect of the XDATA638C descriptor copy to6318. Final production C restored and hash reverified. No test-count inflation from repeated unchanged old suites.

Pinned SDCC4.5.0 #15242 on assigned persistent server via `orico-run --light w01` actual exact source-only compile PASS in model-small (REL text5185 bytes, SHA256 b0205167c9e6b03d097101578fd246d1e7ea0073e51bb55e722434086593ccac) and model-large (REL text4672 bytes, SHA256 1ece827614362e9e0e344eab63c7bb802ecfc063575444fa9cf359d73f22e6c7). REL text lengths are not machine CODE sizes. No joint link/target run, byte-level ABI, physical device, firmware/image or release.

Reproduce owner-local:
```sh
python3 research/boot/phase22/w2_nested_descriptor24_test.py /owner-local/phase16 /owner-local/verified_flash.bin
python3 research/boot/phase22/w2_connected_data_tail24_test.py /owner-local/phase16 /owner-local/verified_flash.bin
```
Adjacent exact jm_w2_data_prepare24.c from Phase24L-M is used by connected suite. Only source and tests published, never private archives. NEXT: advance second half of 673B (0x674B/0x67B5) and D228 real selected callback ownership, plus source-only joint C composition. Async transfer/freshness/IRQ/DMA/status settlement, Mask ROM, target global placement and F03/F05 formal blockers remain unresolved.
