# Report-only functional experiments

Research only, **not approved for hardware**. No full SPI image is exported. Do not copy private inputs, reports, or temporary code views to Git.

F01: evaluates the exact W02 branch+index hypothesis from PR #12 (f96adee94ecadf98b7c0583657082099d9b72eba); not a new semantic fix. The original, prior branch-only, and branch+index variants are compared on actual W2 instructions and explicit synthetic inputs. Only the VPD B1 rotation field path is changed. Other VPD pages and UNMAP gates are deliberately untouched.

From repo root:
```sh
python3 patches/nas_build.py evaluate-f01 /owner-local/binaries_only.zip --emulator-root /path/to/pinned-emulator-checkout
python3 patches/nas_build.py evaluate-f01 /owner-local/binaries_only.zip --emulator-root /path/to/pinned-emulator-checkout --module status_dispatch --module event_scan
python3 -m unittest discover -s patches/experiments -p 'test_*.py' -v
```

The optional registered Native modules are individually requalified as before, then all edits packed once from the verified original. The actual packed W2 views are reexecuted. The command refuses output directories, arbitrary manifests and unknown/unqualified modules. The existing Original Reference, Classic and Native modes are unchanged. Classic remains a structural experiment builder, not permission to flash. This command reports a hypothesis, never a release or installation candidate.

Toolchain and pinned emulator core: see [native README](../native/README.md). See [handoff](../../release/handoffs/2026-12-02-W08.4-f01.md) for matrix counts, provenance, limitations and evidence required to advance.

W08.5: F01 evaluation now also requires the bounded W04 packed-image preservation gate, including six rejected mutation controls; no FLUSH/FUA/cache changes or durability approval. See [W08.5](../../release/handoffs/2026-12-02-W08.5-w04-gate.md).

## W05 EXP02 (W08.6)

Report-only Classic or hybrid identity + No Auto Standby evaluation with pinned W05 tests and separate pinned emulator dependencies. Add `--module status_dispatch --module event_scan` for the two Native replacements. The W05 profile is an automatic idle timer bypass only, not a complete Always On solution. No export option, no approval. W03 and W04 preservation gates are required. See [W08.6 handoff](../../release/handoffs/2026-12-02-W08.6-exp02-w03.md) for reproduction and exact pins.

## W08.7–8: parking, virtual media and queue regression

EXP02 requires the pinned W05 parking suite. Optional `--session-emulator-root` accepts the exact ABI8 or ABI9 checkout listed in the corresponding pin manifest; unrecognized source fails closed. ABI9 adds 256 original/candidate queue lifecycle pairs; both session versions run the W05 taskfile/error-boundary gate (11,264 pairs and four rejected valid-CRC mutants). Use the W05 checkout pinned in exp02.py including test_taskfile_abi8.c. A missing optional session root produces null, not a pass. These are bounded research checks, not physical completion or recovery proof. See [W08.8](../../release/handoffs/2026-12-02-W08.8-abi9-queue.md).

## W08.9 — EXP03 F03 candidate

Add `--experimental-f03` to `evaluate-exp02` to build a report-only experimental high start-LBA rejection on the original malformed-descriptor error route. SDCC required even for Classic; no export or arbitrary manifest. It preserves zero-count no-op and valid-width local behavior, and rejects nonzero ranges with start LBA outside 48 bits. Not a complete UNMAP safety fix: capacity, end LBA, physical mapping, host error completion and autonomous continuation remain unproven. Default EXP02 unchanged. See [W08.9](../../release/handoffs/2026-12-02-W08.9-f03.md).

## W08.10 — EXP04 F03 end-LBA candidate

`--experimental-f03-end` in `evaluate-exp02` implies the EXP03 prefix and adds a guarded end-range width check. Classic EXP04 verified on final packed code; Hybrid not yet rerun. Crossing the 48-bit last-sector boundary is rejected; equality is legal. The explicit initialized continuation fixture clears the stage on rejection, while injected stale continuation still selects the old callback (reachability unknown). Capacity, physical mapping, host error completion and actual asynchronous scheduler behavior remain unproven. No export. See [W08.10 handoff](../../release/handoffs/2026-12-02-W08.10-f03-end.md).

## W08.11 — EXP04 capacity provenance

Full Hybrid EXP04 qualified. The ABI9 session path now adds a bounded capacity-source/promotion/READ CAPACITY fragment check and explicit out-of-capacity UNMAP counterexamples. It protects current behavior but does not approve it: 2,048 local out-of-capacity ranges still accepted. ABI8 reports this new test not-run. No new firmware edits. See [W08.11 handoff](../../release/handoffs/2026-12-02-W08.11-capacity.md).

## W08.12 — EXP05 capacity-table candidate

`--experimental-f03-capacity` selects report-only EXP05 and requires exact ABI9 session root; excludes EXP04 flag. Actual packed Classic tests reject all 2,048 previously reproduced local out-of-table ranges. Uses the RC16 context table under explicit stable-buffer/table assumptions, adds one temporary stack byte. Does not prove physical capacity, mapping, freshness, host completion or IRQ safety. No export. See [W08.12](../../release/handoffs/2026-12-02-W08.12-f03-capacity.md).

## W08.13 — unified qualification

Use `python3 patches/experiments/restore_env.py /owner-local/w08-env --github-cli` (or `--cache`), then `python3 patches/experiments/qualify.py all /owner-local/binaries_only.zip --environment-root /owner-local/w08-env --profile exp05`. Default profile EXP02; EXP05 explicit; R1/R2 not combined. Original, Classic and Hybrid are distinct; standalone Native rejects. Optional external local output only after gates, never a release. Four registered W2 modules; current ABI14 separately pinned alongside historical ABI9. See [W08.13 status and limits](../../release/handoffs/2026-12-02-W08.13-qualification.md).

## W08.14 — ABI15 startup and placement qualification

W08.13 full all run completed PASS on Original/Classic/4-module Hybrid EXP05. New ABI15 startup and actual packed caller/stack gates pass independently on the same images; full all command after final routing change not rerun. Restore fresh environment with new 142-source lock; `--environment-root` now resolves seven roots, retaining ABI9 and ABI14. EXP05 stack +1 byte beyond existing frame, full-stack wrap and denied-read traps remain explicit blockers; no physical IRQ/transport proof. See [W08.14](../../release/handoffs/2026-12-03-W08.14-abi15-placement.md).

## W08.15 — common memory helper research

Four additional SDCC-linked W2 candidates are report-only, not default Hybrid modules. `memory_eval.py` verifies actual packed local ABI and explicitly measures CODE-as-data counterexamples on original, prior Hybrid and combined experiment. All modified profiles expose changed code bytes to a synthetic arbitrary pointer. Actual reachable source ranges remain unproved. See [W08.15](../../release/handoffs/2026-12-03-W08.15-memory-helpers.md).

## W08.17 — W1b0 initializers

`w1_eval.py` links three exact W1 bank0 extents, verifies encoded/decoded packing and other-bank preservation, and replays actual upstream caller and ABI15 startup/service oracles. Each module and combined image are report-only, independent of ordinary Hybrid. No actual physical IRQ, transport or release proof. See [W08.17](../../release/handoffs/2026-12-03-W08.17-w1-initializers.md).

## W08.18 — cross-window EXP05

`cross_eval.py` reconstructs the exact prior four-module W2 Hybrid and combines three registered W1b0 initializers, independently validates all views, runs actual packed startup and current C09B and local W2 gates. Historical ABI9/14 session and parking gates requiring unchanged W1 remain excluded from this joint experiment; no default profile or output. See [W08.18](../../release/handoffs/2026-12-03-W08.18-cross-window.md).

## W08.19 — cross-window qualification command

Restore the 250-source lock with `restore_env.py`, then `python3 patches/experiments/cross_complete.py /owner-local/binaries_only.zip --environment-root /owner-local/w08-env-250`. Exact W08.18 image-only opt-in for historical W1 guards; independent standard C52 and current 240B startup. All three stages completed individually and aggregate checked; full wrapper not rerun in one invocation. Report-only; see [W08.19](../../release/handoffs/2026-12-03-W08.19-complete-gates.md).
