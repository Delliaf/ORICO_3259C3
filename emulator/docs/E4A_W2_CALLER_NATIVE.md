# E4A — staged native W2 caller differential (2026-12-03)

Existing #15 / PR16; parent 74d995a440eca022b707a2ae0867472d905d310b. Linked first checkpoint 4be3713061a852b75976d404a2058a4d6f94ec44.

## Implementation and scope

Ported the existing Phase16 ordered caller contract (w2_caller_reference.py) to the ABI15 native CPU runner with an explicit OrderedBus. Snapshot validation binds access order, CPU site, cursor, observed values and trace. No asynchronous events, no guessed reads or automatic readiness; denied site/direction/value access traps. Native isolated caller driver has **synthetic initial entry** at 7C5C/SP6F, not actual continuous reset. It checks first loop entry, callback selection, actual computed call/return frame, strict missing inputs, UART wait and terminal replay. Uses the same oracle as Phase16; native engine independence is not oracle independence.

Two modes: default 184 cases (92 per logical view) or full 8248 cases (4124 per view). These are staged plans, **not executed original cases**. Full mode can compare the six summary fields against the exact pinned historical report, including whole matrix hash and instruction count, and returns exit 2 on differential mismatch. Report retained on completed comparison. An interrupted or failed execution may leave an empty reserved report, not evidence.

## Executed on persistent source-only VM

Python 3.12.3, pre-existing native library SHA256 f83759783ef878b858a62c9acc3b4603816293867e33d9f275bb4c3f590fc597. Source SHA256 cf4019d11aea0dc320721fe6a567807bfddbad88d50b00afa5e0dbb263d63e92; test SHA256 09d944e1d0465ad13e5ce6e413c74e15f1cd5d907eab631a42def6f169444fce.
- First preflight caught missing seed for write-only 7C04. Fixed by assigning explicit synthetic sentinel to written addresses only; no new observation inferred.
- First checkpoint 3/3 tests PASS, 1.542s.
- Second checkpoint 7/7 targeted tests PASS, 1.267s:
  `orico-run emulator python3 -B -m unittest -v emulator.tests.test_w2_caller_native emulator.tests.test_w2_b575_return`
- Actual native synthetic instruction sequence verifies read/write, wrong site/value/direction trap, exact snapshot replay and denied access non-retirement. 12 invalid snapshot rejections, six external-event rejections, six differential field mismatch checks. All 4124 per-view plans constructed, counts match historical report; pinned report hash read and altered report rejected. Existing B575 targeted tests repeated because staged caller builds on same mode6 startup profile.
- No full unchanged native regression; no original input, target, hardware, private transfer or release qualification.

## Reproduction after approved EMU-private input route

Use existing runner and private output paths provisioned by INFRA. Do not copy GHIDRA scratch across roles. First run the existing B575 native return matrix twice with the exact owner ZIP; compare complete reports. Then smoke the isolated caller twice:
```
python3 -B -m emulator.tools.w2_b575_return <approved-owner-zip> --out <new-private-report>
python3 -B -m emulator.tools.w2_caller_native <approved-owner-zip> --out <new-private-report>
```
Only after bounded smoke is qualified, full differential:
```
python3 -B -m emulator.tools.w2_caller_native <approved-owner-zip> --full --reference emulator/docs/results/E4A_W2_CALLER_REFERENCE.json --out <new-private-report>
```
Do not infer continuous reset-to-callback or physical ownership from isolated matches. Native actual reset-to-caller integration remains next after original B575/caller evidence. Access request #17 comment7389851456 is still pending at this checkpoint; no permissions expanded. W01 Phase24B/C, real IRQ/DMA ingress and all four formal AUDIT blockers unchanged.
