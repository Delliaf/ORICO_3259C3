# NAS Edition unified offline builder

**Current commands:** [registered builder W08.31](../REGISTERED_BUILDER.md). The examples below use the historical selectable W2 Hybrid path; standalone Native is blocked.

Research only, **do not flash**. G0–G6 still apply. The default is in-memory, not writing an image. With --experimental-output-dir use a fresh directory outside the repository. No proprietary inputs or generated images in Git or public CI.

## Commands from repository root

```sh
python3 patches/nas_build.py original-reference /owner-local/binaries_only.zip
python3 patches/nas_build.py nas-classic /owner-local/binaries_only.zip --manifest /owner-local/reviewed-v2.json
python3 patches/nas_build.py nas-hybrid /owner-local/binaries_only.zip --emulator-root /path/to/pinned-emulator-checkout
python3 patches/nas_build.py nas-hybrid /owner-local/binaries_only.zip --emulator-root /path/to/pinned-emulator-checkout --module event_scan
python3 patches/nas_build.py nas-hybrid /owner-local/binaries_only.zip --emulator-root /path/to/pinned-emulator-checkout --module status_dispatch --module event_scan
```

Classic means guarded packing, not semantic approval. Use v2 schema (see ../original-reference.json and ../builder_v2.py). Hybrid accepts no arbitrary manifest; only registered modules are accepted. Default remains status_dispatch for compatibility with W08.2. Repeat --module to choose a subset; order does not change the result. No unknown/free placement, no standalone reconstructed firmware. Every selected module is compiled twice, checked for exact original SHA, Intel HEX bounds/checksums, linker map, opcode/branch whitelist and candidate SHA. Registry checks all code and protected ranges for overlap even when a module is not selected. Packing preserves unrelated W2 code, W1 and device configuration; event_scan builds execute the packed W2 views directly in a composition test. Both individual and combined builds are experimental. A failed gate stops the build. Rebuild from Original Reference for file-level rollback, never apply a patch to an already modified image.

Toolchain: SDCC 4.5.0 #15242 (sdas8051 from same package), uCsim 0.8.15 (ucsim_51), GCC, Python 3.13.5. Pinned emulator core in PR16 commit 1a0fad859299aa00cd626e893e3bfd93f321746b; the three consumed core files are verified by Git blob in build.py. Obtain that source in an isolated worktree; do not merge its branch or resource archive. Tested Debian trixie packages: sdcc, sdcc-libraries, sdcc-ucsim 4.5.0+dfsg-1. See W08.2 handoff for package hashes. Firmware-free tests:
```sh
python3 -m unittest discover -s patches/native -p 'test_*.py' -v
```

Hybrid module inventory:
- status_dispatch, W2 A178..A1CC (85 bytes): 1,048,576 original-vs-new native CPU cases, 131,072 original and 131,072 compiled cases in uCsim. CCAC call A1CD, original RET A1D0 and CCAC body unchanged. See [W08.2](../../release/handoffs/2026-12-02-W08.2-native.md).
- event_scan, W2 C685..C6AB (39 bytes): ordered first-nonzero scan of logical XDATA 4B00..4B03; no new writes, no inferred physical meaning. 1,065,024 packed differential cases incl. 64 deliberate denied reads; 532,480 sequential status calls in selector0; 66,560 cases each for original and compiled in independent uCsim. See [W08.3](../../release/handoffs/2026-12-02-W08.3-multi-native.md).
- always_on, drive_identity, trim_unmap, write_cache, flush_fua, queue_manager, port_recovery, reset_diagnostics: not registered, disabled. Existing streams own semantics.

Both native modules use original allocated CODE spans, no additional static IRAM/XRAM or stack beyond original call/return. Neither is a bug fix. Interior entry/indirect branch and IRQ timing remain unresolved. Event scan changes DPTR setup from repeated literal loads to selected-DPTR increments under the experimental profile; no hardware claim. No release approval.

Functional hypothesis experiments are separate from Hybrid selection; see [report-only F01 evaluator](../experiments/README.md). No approved functional feature.

## W04 preservation gate (W08.5)

Unified Hybrid builds now automatically compare original and packed W2 behavior on 67,584 bounded FLUSH gate/completion, error preservation, WCE and FUA scenarios, plus six rejected negative controls. Report-only F01 repeats the gate on its final hybrid. Checked Classic is available with `--emulator-root /path/to/pinned-emulator-checkout`; without that option Classic is structural-only. A failed gate prevents output. Local behavior equivalence is not physical durability or FUA translation proof. CC8E is an explicit synthetic boundary, not executed. Lower-level historical tools retain prior behavior. See [W08.5 handoff](../../release/handoffs/2026-12-02-W08.5-w04-gate.md).

## W03 preservation gate (W08.6)

Unified Hybrid, checked Classic and final functional evaluations now require an additional 1,664-pair original/packed parser and capability regression plus three rejected controls. It explicitly reports retained F03 high-LBA truncation and F02 logical-index capability ambiguity, and does not prove capacity validation, physical port isolation or UNMAP safety. See [W08.6 handoff](../../release/handoffs/2026-12-02-W08.6-exp02-w03.md).

## W08.48 actual provisional Native link (research-only)

nas_build.py probe-native-link is the primary builder's explicit real SDCC
link-diagnostic stage for the separate 24LM + 24NOP input sets. See
[W08.48](../../release/handoffs/2026-12-04-W08.48-target-link-probe.md) for
the reproducible command and exact manifest pins. The linker resolves four
actual SDCC runtime definitions from three selected pinned members, then
deliberately fails on the four unknown HAL/API symbols. No fake HAL, CODE
placement or generated image leaves the temporary directory. A successful
diagnostic command is **not** a successfully linked firmware.
