# CLASSIC F05 — generic resource tradeoff and outcome-bound settlement

Existing PR11/legacy #5. Parent 0bd58bf1458f50c71fe421980d533118521dae4c. Recovered prior result 012 and corrected erroneous test blob reference; explicit resume/result schema references validated on persistent lab. Source-only work, no actual device or original image.

## Generic resource comparison

Pinned earlier source 74df0c0117284bb0aa92958e5c75f739b1d522bb. Identical synthetic fixture, SDCC4.2.0/uCsim0.6.4 C52, three compilation options, two fresh runs each. All 26 assertions pass each run, exact selected metrics. Stack-auto 63-byte observed growth, 5861 whole fixture code bytes, 82 linker-allocated external data bytes. Size optimization with stack-auto unchanged. Static-large size-optimized variant 15-byte observed growth, 5345 whole fixture code bytes and 172 allocated external data bytes. See COMPLETION-POLICY-RESOURCE-COMPARISON.json. Reduces observed stack by 48 bytes at cost of 90 more static external data bytes. Static allocation is not reentrant and must not be adopted without verified serialized calling and actual memory ownership. Fixture metrics include test/support code; no worst-case bound or actual controller fit.

## Correctness change

Earlier generic API required a token-bound settlement but did not check which staged outcome it confirmed. A confirmation of an earlier outcome could be accepted after the outcome changed. New explicit expected-outcome argument rejects that mismatch, retains all prior guards, and does not increase persistent context size. This is a defect in the proposed component, not a new observation of original firmware. Host GCC13.3.0 O0/O2 strict warnings and UBSan pass. Deliberate removal of expected-outcome guard rejected by the new stale-confirmation assertion. Source-only generic simulator builds repeat twice per configuration: 28/28 checks each, stack-auto 63-byte growth/6040 whole fixture code/82 linker external data; static-large 15-byte growth/5508 whole fixture code/173 external data. Context/token/slot sizes 31/17/11 bytes. Explicit eight-byte fixture result separate. Actual physical event attribution and settlement provenance still required. No independent review, original replay, linked device image or hardware validation. Source and result exact Git readback; see COMPLETION-POLICY-OUTCOME-RESULT.json.

## Scope and next action

No new hardware operations, private transfer, modified firmware, target integration or release. Reviewed W01/DIAG fc5d232, EMU 0a47f89 (independent bounded original replay, not continuous full boot), GHIDRA e5a9a2c and W08 0f93227. Preserve four formal audit blockers and W08 export hold. Resource tradeoff is generic engineering evidence, not permission to select real device placement or change compiler strategy globally. Actual caller serialization, reentrancy, ABI and memory ownership require independent qualification before adoption.
