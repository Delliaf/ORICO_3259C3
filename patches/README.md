# Offline experimental image builder — W08

**Current entry point:** [registered builder W08.31](REGISTERED_BUILDER.md), `python3 patches/nas_build.py profiles`. Ten exact profiles, owner-local packing, separate qualification and explicit Native refusal. The following sections preserve historical low-level tools.

**No approved image. Do not flash.** This is an offline file transformer, not a flasher. It is intentionally limited to the exact ORICO USB dump identified in firmware/baseline.json. An output with valid CRCs is not evidence that the hardware boots or that the change is semantically correct. Both-copy policy is a test policy, not validated boot selection.

Python 3 standard library only. Keep original input outside Git. Dry runs (default) only construct bytes in memory and print a JSON report:

```sh
python patches/builder.py local/input/binaries_only.zip patches/noop.json
python patches/builder.py local/input/binaries_only.zip patches/F01-candidate.json
```

The candidate is for structural testing only. It forces the alternative VPD B1 branch, without changing its LUN index. W02 must establish provenance of the RPM table and correct physical-port mapping before a real identity patch can be accepted. Do not add F04/F05/F06 or TRIM edits based on conjecture.

`--experimental-output-dir` writes to a new directory only, with exclusive file creation and SHA-256 readback. The name EXPERIMENTAL_NOT_APPROVED.bin deliberately does not imply USB update-package format. Output generation is not installation permission. If file writing fails, discard the incomplete directory. Do not commit generated images. No hardware commands.

Manifest fields: schema=1, unique ID, exact baseline SHA-256, bank_policy=both-window2-copies, status=experimental-not-approved, edits list. Each edit is a finding ID, CPU address 0xNNNN, exact expected bytes and same-length replacement (hex without spaces). Builder rejects wrong hash, malformed manifest, overlap, no-op edit, size changes, out-of-bounds address, wrong original bytes in either bank. Empty list is identity/no-op. The address bound is a mechanical check, not a proof of code/instruction boundary or approval of arbitrary patches. No signature/approval enforcement beyond experimental label. Human review required.

Recalculate code CRC, footer, footer mirror at +208, then header CRC. Verify all 10 CRCs by two implementations, 2 footer mirrors, EXROMEND, code copy consistency and all changed offsets. See [report](../release/W08-2026-12-01-builder.md).

Tests without baseline: `python -m unittest discover -s patches -p 'test_builder.py' -v` (13 skipped by design). With original input (PowerShell):

```powershell
$env:ORICO_BASELINE = 'C:\path\binaries_only.zip'
python -m unittest discover -s patches -p 'test_builder.py' -v
```

No new CI workflow in this branch; W07 can integrate firmware-free suite after review.

## W08.2 unified builder and first native module

Use [native/README.md](native/README.md) for all three modes via nas_build.py. Legacy v1/v2 entry points retained. Hybrid is a bounded experimental equivalence build, not a functional fix or release. Standalone Native is blocked.
