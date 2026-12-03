# Registered NAS Edition builder — W08.32

**Research only. Do not flash.** A successful build establishes exact file identity and structural validity, not hardware safety. Native remains blocked until complete target code, ROM, placement and ABI are known. This is a new front end to the existing tools, not a second packer.

## Owner-local quick start (Windows 11 or Linux)

Python 3.10+ standard library for registered packing. Keep the original ZIP and all results outside the repository. Use a checkout with exact LF source bytes (Git core.autocrlf=false); pinned Git blob checks deliberately reject newline-converted files.

From the W08 checkout root (PowerShell example):

```powershell
py -3 patches/nas_build.py profiles
py -3 patches/nas_build.py doctor
py -3 patches/nas_build.py check-input "D:\ORICO\binaries_only.zip"
py -3 patches/nas_build.py pack original-reference "D:\ORICO\binaries_only.zip" --experimental-output-dir "D:\ORICO\reference-new"
py -3 patches/nas_build.py verify-image original-reference "D:\ORICO\binaries_only.zip" "D:\ORICO\reference-new\ORIGINAL_REFERENCE.bin"
py -3 patches/nas_build.py pack joint-exp05 "D:\ORICO\binaries_only.zip" --report-dir "D:\ORICO\joint-report-new"
```

On Linux replace py -3 with python3 and use normal absolute paths. All output directories must be new, outside the source checkout, and have an existing parent. Packing defaults to in-memory. The report lists every changed Flash offset, exact image SHA256, module map, provenance, blockers and G0–G6 status. The reference export writes a verified original, SHA256SUMS.txt and report.json. It is not a vendor USB update package. Single raw inputs are accepted only at the exact baseline hash and size; only the two-dump ZIP verifies matching independent dump members and header. Physical backup/restore is not confirmed.

## Registry

| Profile | Total SPI diff | Input beyond original | Export in registered interface |
|---|---:|---|---|
| original-reference | 0 | none | original only |
| classic-exp02 | 42 | pinned W05 manifest | use existing checked-Classic path |
| classic-r1 | 44 | pinned W05 manifest | use existing checked-Classic path |
| classic-r2 | 50 | pinned W05 manifest | use existing checked-Classic path |
| classic-e1 | 84 | pinned W05 manifest | use existing checked-Classic path |
| classic-e2 | 90 | pinned W05 manifest | use existing checked-Classic path |
| classic-exp05 | 418 | none | only after fresh full registered qualifier |
| w1-only | 61 | 3 W1 modules | report-only |
| hybrid-exp05 | 680 | 4 W2 modules | only after fresh full registered qualifier |
| joint-exp05 | 729 | 7 W1/W2 modules | report-only |
| nas-native | — | missing complete target code/ABI | blocked |

All hashes and exact module placements are available in the machine-readable profiles command. No automatic combination of W05 experiments, EXP05, or report-only W1 modules.

For the five W05 profiles, obtain the existing W05 manifests at commit e937439f5b33d8fbe7658ae85c41cb863efb4419 (separate checkout; no merge). Example from an authorized repository checkout:

```powershell
git fetch origin research/W05-incident-20261201
git -c core.autocrlf=false worktree add --detach ..\orico-w05 e937439f5b33d8fbe7658ae85c41cb863efb4419
py -3 patches/nas_build.py pack classic-e2 "D:\ORICO\binaries_only.zip" --manifest-dir "..\orico-w05\research\recovery\classic"
```

Only the corresponding exact file is accepted; no hand editing. All registered pack/verify commands are offline, with no toolchain or network calls.

## Stage A — compile separately (Linux amd64, source-only)

The historical recovered module bytes are the default for registered Hybrid packing. This does **not** establish fresh compilation or CI attestation. Optionally compile using the existing source-only entrypoint (coordinator-approved CI or owner-local Linux):

```sh
python3 patches/nas_build.py compile-modules build --package-cache /owner-local/verified-debs --output /owner-local/modules.json
python3 patches/nas_build.py compile-modules verify /owner-local/modules.json
python3 patches/nas_build.py pack hybrid-exp05 /owner-local/binaries_only.zip --bundle /owner-local/modules.json
```

The compiler entry also supports --download-packages, but never accepts the original. The bundle contains only the seven pinned reconstructed modules and metadata. No automatic transfer or upload. Source and package pins and actual code hashes are checked by the existing ci_compile.py. No changed workflow is required for local invocation.

## Stage C — full qualification (Linux amd64)

Restore the existing 250-source/3-package environment with the cache or authorized gh interface. Then verify the exact cache and run the existing full qualifier through the registered CLI:

```sh
python3 patches/nas_build.py restore-environment /owner-local/w08-env --cache /owner-local/dependency-cache
python3 patches/nas_build.py verify-environment /owner-local/w08-env
python3 patches/nas_build.py qualify-registered joint-exp05 /owner-local/binaries_only.zip --environment-root /owner-local/w08-env --report-dir /owner-local/joint-qualified-report
python3 patches/nas_build.py qualify-registered hybrid-exp05 /owner-local/binaries_only.zip --environment-root /owner-local/w08-env --experimental-output-dir /owner-local/hybrid-research-output
```

The W08.32 preflight checks the exact pinned restore helper and lock, then all 250 source and three package digests. Qualification reconstructs a new temporary environment from those cache files, never executes the old extracted tree, and runs on a private fixed raw baseline copy. A second hash check occurs in the existing restore helper. The temporary root is removed on exit; the parent report retains original ZIP input evidence, while the child sees a raw copy. The host and source checkout must still be trusted. This is not a security sandbox. GitHub Actions private-input commands through nas_build.py and registered_build.py are refused before input loading; existing lower-level standalone tools remain subject to the same owner-local policy. Source-only commands are still allowed.

The full registered path is implemented for Classic EXP05, W2 Hybrid EXP05 and Joint EXP05. The subprocess must actually succeed, include all mandatory stage reports and match the registered SPI digest; no cached PASS is accepted. Joint stays report-only. An allowed output is named EXPERIMENTAL_NOT_APPROVED.bin and accompanied by hashes/report. PRIVATE_qualification.json is an owner-local full report potentially containing original bytes; never commit or upload it. This wrapper's full live SDCC/uCsim qualification has not yet been run in the current environment. G2 stays partial, G3–G6 open even after the existing historical suite passes.

For W05 registered manifests, existing nas-classic with --manifest and --emulator-root invokes checked Classic and may generate explicitly experimental output under its existing policy. Keep profile-specific W05 qualifiers separate. The legacy nas-hybrid --module command retains arbitrary subsets of the existing registered W2 module registry and its original mandatory tests. No W1 report-only promotion. Legacy commands retain prior behavior.

## Tests

```powershell
py -3 patches/nas_build.py selftest
py -3 patches/nas_build.py selftest --baseline "D:\ORICO\binaries_only.zip" --manifest-dir "..\orico-w05\research\recovery\classic" --phase16 "D:\ORICO\ORICO_W01_Complete_Research_Phase16_UNIFIED.zip"
```

The default runs eleven source-only groups; five private-input groups are skipped intentionally. Supplying all three paths enables all sixteen groups. The cache and snapshot tests use synthetic files and explicitly mocked child processes; they do not prove actual toolchain restoration. CI must use the default without any original. Source-only report/qualification failure fixtures are tests of the control contract, not execution of the full target qualifier. Optional pack joint-exp05 --phase16 PATH runs the bounded DIAG replay (stale capacity counterexample remains); no binary output.

## Release boundary

G0 input equality is not a physical backup drill. G1 verified static packing is not semantic safety. G2 offline evidence remains bounded. W08.28 descriptor/table coherence counterexamples and W08.29/30 FLUSH regression remain blocking; W05's detached guard prototype is not a placement-approved manifest and is deliberately absent. E1/E2 have conditional CODE-read intersection ABFF. Native rejects with an explicit missing component list. Never flash or treat the original reference as a hardware recovery guarantee without the separate approved procedure.
