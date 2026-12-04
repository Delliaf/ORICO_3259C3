# Registered NAS Edition builder — W08.39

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
| classic-exp02 | 42 | pinned W05 manifest | report-only (audit hold) |
| classic-r1 | 44 | pinned W05 manifest | report-only (audit hold) |
| classic-r2 | 50 | pinned W05 manifest | report-only (audit hold) |
| classic-e1 | 84 | pinned W05 manifest | report-only (audit hold) |
| classic-e2 | 90 | pinned W05 manifest | report-only (audit hold) |
| classic-exp05 | 418 | none | report-only (audit hold) |
| w1-only | 61 | 3 W1 modules | report-only |
| hybrid-exp05 | 680 | 4 W2 modules | report-only (audit hold) |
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

The historical recovered module bytes are the default for registered Hybrid packing. INFRA TASK-17-003 independently compiled all seven exact source-pinned modules twice and matched every expected padded hash. This establishes source-only reproduction at those pins, not a fresh compile in the current invocation or CI attestation. Do not repeat unchanged compilation merely to increase counts. Optionally compile using the existing source-only entrypoint (coordinator-approved CI or owner-local Linux):

```sh
python3 patches/nas_build.py compile-modules build --package-cache /owner-local/verified-debs --output /owner-local/modules.json
python3 patches/nas_build.py compile-modules verify /owner-local/modules.json
python3 patches/nas_build.py pack hybrid-exp05 /owner-local/binaries_only.zip --bundle /owner-local/modules.json
```

The compiler entry also supports --download-packages, but never accepts the original. The bundle contains only the seven pinned reconstructed modules and metadata. No automatic transfer or upload. Source and package pins and actual code hashes are checked by the existing ci_compile.py. No changed workflow is required for local invocation.

## Stage C — historical qualification suite (Linux amd64; report-only)

Prepare the existing 250-source/3-package cache. `prepare-cache` deduplicates the 76 unique pinned Git objects and prefers local Git, then an explicitly supplied source cache. Missing source/package downloads require `--fetch-missing`; only pinned URLs and hashes are used. Existing package-cache directories are read-only inputs. Actual persistent W08 lab restoration passed with SDCC 4.5.0 #15242 and uCsim 0.8.15. Keep private original work owner-local; the persistent Termalin host is source-only. Commands for an authorized owner-local Linux environment:

```sh
python3 patches/nas_build.py prepare-cache /owner-local/dependency-cache --source-cache /owner-local/existing-cache --package-cache /owner-local/verified-debs
python3 patches/nas_build.py restore-environment /owner-local/w08-env --cache /owner-local/dependency-cache
python3 patches/nas_build.py verify-environment /owner-local/w08-env
python3 patches/nas_build.py qualify-registered joint-exp05 /owner-local/binaries_only.zip --environment-root /owner-local/w08-env --report-dir /owner-local/joint-qualified-report
python3 patches/nas_build.py qualify-registered hybrid-exp05 /owner-local/binaries_only.zip --environment-root /owner-local/w08-env --report-dir /owner-local/hybrid-research-report
```

The W08.32 preflight checks the exact pinned restore helper and lock, then all 250 source and three package digests. Qualification reconstructs a new temporary environment from those cache files, never executes the old extracted tree, and runs on a private fixed raw baseline copy. A second hash check occurs in the existing restore helper. The temporary root is removed on exit; the parent report retains original ZIP input evidence, while the child sees a raw copy. The host and source checkout must still be trusted. This is not a security sandbox. GitHub Actions private-input commands through nas_build.py and registered_build.py are refused before input loading; existing lower-level standalone tools remain subject to the same owner-local policy. Source-only commands are still allowed.

The historical registered suite is implemented for Classic EXP05, W2 Hybrid EXP05 and Joint EXP05. It must actually succeed, include all mandatory stage reports and match the registered SPI digest; no cached PASS is accepted. **Even historical success cannot lift formal audit blockers or permit a modified image export.** `historical_suite_completed` is separate from `packed_image_full_qualification=blocked-open-audit`, G2 blocked and export false. PRIVATE_qualification.json is an owner-local report potentially containing original bytes; never commit or upload it. Full actual original-dependent suite still NOT RUN. The four formal F03/F05 review blockers remain open. The detached F05 v2 prototype is not a registered profile. All nine modified registered profiles and modified legacy CLI export requests are held report-only conservatively, without claiming that every untested variant has independently failed review. Only the exact original can be exported through the unified interface.

W05 profile-specific and legacy selectable W2 Hybrid research commands remain available for in-memory evaluation, with their original test requirements. Do not use standalone historical lower-level tools to circumvent the unified CLI export hold. No automatic qualification or physical release.

## Tests

```powershell
py -3 patches/nas_build.py selftest
py -3 patches/nas_build.py selftest --baseline "D:\ORICO\binaries_only.zip" --manifest-dir "..\orico-w05\research\recovery\classic" --phase16 "D:\ORICO\ORICO_W01_Complete_Research_Phase16_UNIFIED.zip"
```

The default runs thirteen source-only groups; five private-input groups are skipped intentionally. Supplying all three paths enables all eighteen groups. The cache and snapshot unit tests use synthetic files and explicitly mocked child processes. Real cache preparation/restoration was separately executed on the persistent source-only lab. Source-only C52 Carry test (new synthetic harness, no original) can be run on the restored toolchain with `python3 -B patches/native/ucsim_carry_banks.py /path/to/w08-env/toolchain/root/usr`; two entries, four register banks, two flag seeds, 16640 normal-return cases, two rejected branch mutations. CI must use the default without any original. Source-only report/qualification failure fixtures are tests of the control contract, not execution of the full target qualifier. Optional pack joint-exp05 --phase16 PATH runs the bounded DIAG replay (stale capacity counterexample remains); no binary output.

## Release boundary

G0 input equality is not a physical backup drill. G1 verified static packing is not semantic safety. G2 offline evidence remains bounded. W08.28 descriptor/table coherence counterexamples and W08.29/30 FLUSH regression remain blocking; W05's detached guard prototype is not a placement-approved manifest and is deliberately absent. E1/E2 have conditional CODE-read intersection ABFF. Native rejects with an explicit missing component list. Never flash or treat the original reference as a hardware recovery guarantee without the separate approved procedure.

## Portable dependency cache — W08.34

Source-only cache transportation separates the exact 250 source paths and three pinned Debian packages from the owner-private baseline. Export/verify/import accept only the dependency inventory, not arbitrary archive members or SPI images. From the repository checkout:

```sh
python3 -B patches/nas_build.py cache-transport export /path/to/verified-cache /path/to/new-dependency-cache.zip
python3 -B patches/nas_build.py cache-transport verify /path/to/new-dependency-cache.zip
python3 -B patches/nas_build.py cache-transport import /path/to/new-dependency-cache.zip /path/to/new-cache-directory
python3 -B patches/nas_build.py restore-environment /path/to/new-env --cache /path/to/new-cache-directory
python3 -B patches/nas_build.py verify-environment /path/to/new-env
```

Run export on the authorized source-only lab using its role runner and scratch directory. Transfer only the exported dependency ZIP by an owner-authorized file route to an owner-local Linux amd64 environment. Keep the original and private qualification output outside Git and off the source-only lab. The ZIP does not contain the W08 checkout itself: obtain the exact W08 branch separately. All destinations must be new and outside source tree. No flash, no release, no modified image output. Actual server archive size 7549051 bytes and SHA256 cb34a6ed2e4ef83e0029d54de596339207b4170a23059ff1d53339eaa03d376f; two same-host exports byte-identical; exact content pins are authoritative across different ZIP/zlib versions. Actual import, restore, version probes and postverify succeeded. Ten negative controls rejected. Run `python3 -B patches/test_cache_transport_actual.py VERIFIED_CACHE SCRATCH` for actual cache regression. Source-only dependency archive remains in W08 scratch w08-34-dependency-cache.zip; not a firmware binary or a GitHub attachment. Transfer into current local container was unavailable (DNS), so no full original-dependent qualifier run. Windows/WSL execution still not tested.

New W1 target-byte composition smoke: `python3 -B patches/native/ucsim_w1_composition.py ENV/toolchain/root/usr`. Three registered W1 bodies, six permutations, four standard C52 register banks, two flag seeds, 256 byte seeds, 36864 calls per complete run; exact prior module digests, no new module compile. Tests re-seed caller registers per invocation; XRAM and cursor state persist within each three-call sequence. Three mutants rejected, first complete run and replay after clean imported-cache restoration matched. This is a candidate-only normal-return synthetic test, not original equivalence, actual caller or IRQ/dual-DPTR/MMIO proof, no profile promotion. All formal audit holds retained.

## W08.35 — independent packed CODE overlap screen (owner-local only)

```sh
python3 -B patches/native/packed_code_union.py PRIVATE_BACKUP.zip PRIVATE_PHASE16.zip
```
The checker independently reconstructs all ten exact registered SPI identities in memory using pinned historical edit projections and archived codec, then compares actual logical byte changes (including inner checksum separately) and reserved extents against W1 conditional sets and combined W2 conditional/local sets. W1 finite domains 2231/1358, W2 2455 per bank; no intersection in these sets. E1/E2 each intersect a separate synthetic W2 witness in both banks. W1 latest nested target addresses not included, all-path unknown, not global placement clearance. Report only; no modified export or full qualification. Never transfer private inputs to source-only CI/lab. Details in W08.35 handoff.

## W08.36 — immutable input and evidence binding

Registered `check-input`, `pack`, `verify-image` and `qualify-registered` now read a single bounded input snapshot. Raw input must be the exact original 524288-byte image. ZIP input is limited to 8 MiB and 64 members, with exactly the two named SPI files and matching header as payloads; optional directory entries are allowed. Extra files, duplicate payloads/paths, nonregular members, unsafe paths and unsupported compression are refused. Do not mix unrelated files into the original backup archive. The report includes the input file's SHA256, size and format separately from the verified raw image digest; two-dump agreement is not a physical backup or restore attestation. The same verified raw bytes reach the qualifier without reopening the original path. This is not a hostile-host sandbox. Legacy CLI modes and pinned historical standalone tools retain their prior behavior.

The full W08 checkout must include the exact sanitized `release/handoffs/2026-12-03-W08.35-packed-code-union.json` evidence. `profiles` and registered packing bind its pinned Git blob/SHA256 to the exact ten-profile registry and actual packed identity/diff count. Missing or modified evidence or a profile mismatch is refused. `code_data_evidence` describes historical exact packed comparison, explicitly not executed in the current invocation. Finite overlap is separate from the synthetic witness: E1/E2 each have two changed-byte hits across both banks; unknown paths and four latest W1 nested targets remain unresolved. No placement approval. Reports for formally blocked profiles retain G2 blocked even after bounded DIAG replay. Historical suite success is not a fresh compiler attestation (`qualification_fresh_compile=false`, `qualification_compile_attestation=not-attested-by-wrapper`) and cannot authorize export. All modified profiles remain report-only.

Server source-only selftest: 16 groups PASS, five intentional private-input skips (21 total) before final boolean attestation refinement; the affected policy test rerun after refinement PASS. Actual owner-local archive and raw snapshot parser tested separately with exact source hash, not a fresh full registered pack or original-dependent suite. Windows/WSL and hardware remain untested. See W08.36 handoff.

## W08.37 — batch-only offline workflow

On a trusted owner-local complete checkout with the exact five W05 Git objects available locally, prepare a new manifest directory. No network request or original is used:
```sh
python3 -B patches/nas_build.py prepare-manifests NEW_MANIFEST_DIRECTORY
python3 -B patches/nas_build.py batch-preflight --manifest-dir NEW_MANIFEST_DIRECTORY
```
If local Git objects are absent, supply the existing exact pinned W05 manifest directory (source commit e937439f5b33d8fbe7658ae85c41cb863efb4419). Preflight verifies the five exact manifest blobs, historical tool/module source pins, seven registered bodies, optional exact module bundle and W08.35 CODE evidence. It does not execute target firmware or attest a new compiler run.

Owner-local only, with verified original:
```sh
python3 -B patches/nas_build.py pack-all PRIVATE_BACKUP.zip --manifest-dir NEW_MANIFEST_DIRECTORY --report NEW_REPORT.json
python3 -B patches/nas_build.py verify-batch PRIVATE_BACKUP.zip NEW_REPORT.json --manifest-dir NEW_MANIFEST_DIRECTORY
python3 -B patches/nas_build.py inspect-batch NEW_REPORT.json
```
Both pack-all and verify-batch require original input and rebuild all ten profiles in memory. Report is canonical UTF-8 JSON with exact input snapshot identity, source-only dependency lock, registered profile identities, actual byte diff counts, preserved audit hold and pinned historical CODE evidence. No firmware file output, not even reference. verify-batch compares exact canonical reconstruction including raw/ZIP input provenance and external/historical bundle origin. Use the same input archive/format and bundle option. inspect-batch verifies report schema and pinned registry, not execution; a plausible declaration can pass inspection without ever having been generated from original bytes. Only verify-batch actually reconstructs. Both private-input commands reject CI markers. New optional --bundle is a verified module container, not fresh compilation attestation.

Actual server source-only suite 19 PASS/5 private SKIP; new orchestration uses synthetic images and explicit mocked packer, actual dependency preflight uses all five real pinned manifests and exact seven historical module bytes. Full new batch using original NOT RUN; prior W08.35 real ten-image evidence is retained, not a substitute for running this new command.

To produce a small batch-only source kit on a trusted complete checkout:
```sh
python3 -B patches/batch_source_kit.py export NEW_KIT.tar.xz --manifest-dir NEW_MANIFEST_DIRECTORY
python3 -B patches/batch_source_kit.py verify NEW_KIT.tar.xz --manifest-dir NEW_MANIFEST_DIRECTORY
```
Verify against trusted source checkout and exact manifests, not a self-reported archive pin file alone. Actual same-host kit 49476 bytes, SHA256 eea2aa5a0d75b5fb150cd94ba3656a2e0258f90b56422da290075d78dbaa423a; 31 source/manifest/evidence files plus SOURCE_PINS.json. Two byte-identical exports, six negative controls, actual isolated directory without Git ran batch-preflight and profiles with same report. Only batch runtime/preflight and needed source pins; not complete checkout or full historical qualification/toolchain kit. For owner-local use transfer source-only kit by authorized route, validate exact archive hash and extract only known regular paths. In extracted directory use manifests/ for batch commands. Full toolchain/cache restoration still requires W08.34 dependency ZIP and full checkout; neither archive contains owner original. Both source kit files retained in W08 scratch, no archive uploaded to Git. Cross-host transfer to current local container unavailable, Windows not tested, four formal blockers remain open.

## W08.39 — verify stored historical EXP05 report consistency

All three registered EXP05 historical wrappers have now actually executed against the exact original on the authorized persistent W08 lab: Joint in W08.38C; Classic and Hybrid independently in W08.39. Their reports retain G2 blocked and all release/export/physical gates. Historical qualification is not complete G2 or current formal blocker closure. For read-only validation of the saved reports against the exact W08.38 batch, use:

```sh
python3 -B patches/qualification_inventory.py BATCH.json --classic-exp05 CLASSIC_REPORT_DIR --hybrid-exp05 HYBRID_REPORT_DIR --joint-exp05 JOINT_REPORT_DIR
```
The checker validates report file hashes, exact profile and input identities, historical fields and gate scope, with no original or new execution. Stored consistency is not an execution attestation; a report producer could fabricate a coherent declaration. Actual three-profile readback and eight negative in-memory controls passed. See W08.39 handoff. No new firmware bytes, modified image export, hardware or release.
## W08.40 — exact historical execution source and common report contract

For a complete W08 checkout:
```sh
python3 -B patches/nas_build.py verify-historical-sources
```
This verifies the exact 86 historical Python/C/JSON source files (489712 bytes) selected from Git commit 981c6cbc454f03fcb9bb526ab9ed8182e044f0b5, using pinned inventory Git blob and SHA-256, each file's size and both digest identities. Missing, changed, oversized or redirected inputs are refused. This is source identity, not execution evidence. Full registered historical qualification now stages that exact inventory in a fresh role-local temporary directory, invokes the pinned restore helper and selected historical script there, then verifies the staged files again. The verified dependency cache, immutable original input, historical test scope and all existing audit gates remain. Complete checkout required for historical qualification and its selftests; the older batch-only source kit is a pinned limited pack/preflight kit, not a full historical selftest environment. No claim of hostile-code sandboxing.

The common historical_contract.py validates explicit historical subtest evidence immediately after execution and when reading saved reports. Nonempty placeholder sections no longer satisfy validation. New executions must also carry the source snapshot record. Older reports retain their actual historical scope and report snapshot status not-recorded; no retroactive proof. A coherent saved declaration is not an execution attestation. Actual isolated restore 250 source paths/3 packages and both qualifier import/CLI help runs succeeded, all 86 staged sources unchanged. Source-only selftest 20 PASS/5 private SKIP at final pin; actual three saved historical reports validated and five new in-memory negative controls refused. No rerun of unchanged historical matrices, no new firmware code, export, hardware or release. New full historical execution from the isolated snapshot has not been run end-to-end.

## W08.42 — one-command fresh source-to-registered build

The primary W08 command now runs **actual pinned SDCC compilation of seven registered historical modules**, packs all ten registered images from an exact owner-local backup, independently rebuilds each exact registered result in memory, and saves the verified compiled bundle and reports in a new private report directory. This is the intended operational builder path for currently reconstructable/registered modules, not a synthetic CPU fixture:

```sh
python3 -B patches/nas_build.py build-source PRIVATE_BACKUP.zip \
  --manifest-dir VERIFIED_W05_MANIFEST_DIRECTORY \
  --package-cache VERIFIED_TWO_SDCC_PACKAGES_DIRECTORY \
  --report-dir NEW_REPORT_DIRECTORY
```

For the exact current CLASSIC standalone No Auto Standby experiment, add `--standalone-manifest PINNED_NO_AUTO_STANDBY.json`. This is a separate verified experimental feature overlay (38 raw changes), **not** a newly approved 11th registered native profile or a firmware export. It produces `standalone.json` alongside the four core outputs.

The resulting directory contains `modules.json` (fresh-compiled seven exact C52 bodies), `compiler.json`, `batch.json` (ten exact registered profile identities), `pipeline.json` (compiler/package/input and artifact hashes), plus optional `standalone.json`. Each file is written exclusively and read back; the command refuses existing directories, source drift, altered package/manifest/input and failed compilations before reporting success. Changed firmware images are reconstructed and verified in memory, not exported. The existing formal audit/export and hardware gates are unchanged.

Actual persistent role execution: two separate fresh compilations produced byte-identical module bundle SHA256 `bc676de428b7e204e8079caf886d948e170c70a95d3b2e10644d580fe4ba0881`, and the same exact ten-profile batch SHA256 `825f079275dc9e65b474d7133483df3a32f9cfdc5069a4b86e98c96cba555d4c`; all registered image identities/byte-diff counts and checksum/gate fields match the prior real W08.38 batch. The standalone review SHA256 `621469592ca13611a0b22f9cbb1e28c25e020c1bf43785450c542178fcf2ee77` equals prior actual standalone review byte-for-byte, candidate image SHA256 `03dc56137b38034441e782400dd397e8341d7fa7f3ac0fe050fec2119c717d39`. Five essential fail-closed early-refusal scenarios passed. **No newly compiled full independent W1/W2 Native firmware**, target ABI/ROM binding, physical admission, modified .bin export, or release approval. Source-to-registered-profile build is functional today; completed NAS Edition still requires new independently reviewed semantics and target linkage. See W08.42 handoff.

## W08.43 — native W2 object compilation in the primary builder

Add `--w01-sources-dir W01_EXACT_24LM_C_SOURCE_DIRECTORY` to the working `python3 -B patches/nas_build.py build-source ... --report-dir NEW_REPORT_DIRECTORY` command. The source directory must hold the eight exact W01 semantic C modules pinned to W01 commit `dcf78236961cbf23ae5e1b35f211e98ca766fcb3`.

The new `patches/native/w01_object_build.py` checks exact Git blobs, compiles each source twice with real pinned SDCC 4.5.0, and emits eight linkable MCS-51 `.rel` objects and a deterministic `sdar -rcsD` archive. All sources compile in distinct directories to prevent basename collisions. The main builder persists `w01_jm_w2_*.rel`, `w01_semantic_w2.lib`, and `w01_objects.json` next to the legacy seven-module/ten-profile report set. Without this flag the previous builder behavior remains unchanged.

Actual compiled archive SHA256 `f3a2ed3401bd4a0018b0152dc57b98aaa10c008dde1e1bf7a05afa805660e85c`; native object report SHA256 `bfdbba859173ce178a22028269fbb918c1e05132f67a96e437e94e6a23dfcd7a`. The final real one-command original-dependent pack returned unchanged ten-profile batch SHA256 `825f079275dc9e65b474d7133483df3a32f9cfdc5069a4b86e98c96cba555d4c` and seven-module bundle `bc676de428b7e204e8079caf886d948e170c70a95d3b2e10644d580fe4ba0881`.

Unbound hardware-memory API: `_jm_cread`, `_jm_xread`, `_jm_xwrite`, and SDCC `_jm_xwrite_PARM_2` parameter location. Runtime imports: `__gptrget`, `__gptrput`, `__mulint`, `__mulint_PARM_2`. Unexpected imports, duplicate definitions, mismatched source pins, and missing source files fail closed. No ROM addresses or HAL bodies were invented.

**No full W1/W2 independent target firmware has been linked or packed from these eight objects.** Reviewed physical CODE addresses, bank mapping, HAL/Mask ROM ABI, IRQ and stack/overlay lifetime, original native comparison and authoritative F03/F05 ownership are required to integrate the library into a genuine image. No modified `.bin` export, G2/G3–G6 gate waiver, hardware activity or release is claimed. See W08.43 handoff.

## W08.44 — verify a persisted actual source-driven build

`verify-source-build` is a read-only continuation of `build-source`. It accepts
only an existing artifact directory and independently retained SHA-256 pins
for its pipeline report and any declared standalone/native manifest. For
example, the exact W08.43 result (private lab output, not a flash image):

```sh
python3 -B patches/nas_build.py verify-source-build SAVED_W08_43 \
  --pipeline-sha256 a24a3ecaac40a76e183b046852d44b9378e39e38c0c42aea8f037d8c92e1804b \
  --native-manifest-sha256 bfdbba859173ce178a22028269fbb918c1e05132f67a96e437e94e6a23dfcd7a \
  --standalone-sha256 621469592ca13611a0b22f9cbb1e28c25e020c1bf43785450c542178fcf2ee77
```

The first two pins are the exact published W08.43 combined builder and native
object reports; the third is the unchanged published W08.42 standalone report.
For other builds retain their original CLI `files_sha256` independently of
the result directory. Do not generate the expected digest from untrusted
received artifacts and call that authentication. The report-only check
validates each output, exact registered-profile catalog, compiled module
identity, native source/object/symbol identity and scope flags. It is not a
fresh compiler/packer invocation, independent execution or target placement
proof. A successful verification does not permit target linking with unknown
bindings, modified image export, hardware admission or release.
`build-source` now performs this same complete persisted-artifact check before
returning success, using its in-memory expected bytes.

### Native relocatable input requirements (W08.45)

The saved-source verifier additionally reports exact unlinked SDCC area declarations from the eight pinned native objects: 7726 CODE bytes, 47 direct-data bytes, 3 bit-area bits and 8 register-bank bytes declared per object. These are not a linked footprint, physical free space or placement approval. HAL/runtime/startup/stack and target ownership remain unresolved. Unexpected nonempty allocation areas or address/flag drift are refused. The updated full source-build regression reproduced all 15 prior artifact hashes.

## W08.46–47: Native source-set preparation

Separate, exact source-only compiler inputs are available through the same
front end. The previous 24LM default stays byte-identical; 24NOP adds three
original-referenced semantic prefix modules with separately pinned W01
source and independent compiled-object digests.

```sh
python3 -B patches/nas_build.py compile-native-inputs --source-set 24nop \
  --sources PINNED_24NOP_SOURCES --package-cache PINNED_SDCC --report-dir NEW_24NOP_DIR
python3 -B patches/nas_build.py inspect-native-inputs \
  --base-dir SAVED_W08_43 --base-layout pipeline \
  --base-sha256 bfdbba859173ce178a22028269fbb918c1e05132f67a96e437e94e6a23dfcd7a \
  --extension-dir SAVED_24NOP \
  --extension-sha256 1dad3b4d5d09be0a120cc867070234cc438f13ac05d523eedb92e5d425db9b6c \
  --package-cache PINNED_SDCC
```

Use the published W08.43 and W08.46 manifest hashes, not hashes first
generated from untrusted received output. Base layout components (default)
also accepts an exact source-only 24LM artifact directory. Pipeline layout
consumes only the declared native subset; use verify-source-build to verify
the full historical pipeline. The inspection checks each archived object
against its separately saved bytes and reports actual runtime-library symbol
providers and unlinked area declarations. The 24NOP overlay declarations
remain unqualified for final allocation/reentrancy. No new combined image
profile, HAL/ROM binding, link map, modified firmware or release permission.

## W08.49 — unified Native 24LM + 24NOP source stage

The original build-source command now accepts the pinned eight-module W01
24LM source set via --w01-sources-dir and the separate three-module W01
24NOP set via --w01-extension-sources-dir. The optional --probe-native-link
runs a true but incomplete pinned SDCC linker stage with four genuine
unresolved HAL imports. All new outputs have exact manifest and symbol
integrity, and the saved report verifier remains independent of the original.
The legacy build-source mode is unchanged. No Native image, physical
qualification, export or release is implied.

See release/handoffs/2026-12-04-W08.49-unified-native-source-build.md.

## W08.50 — three pinned Native W2 source sets, 13 relocatable objects

The actual original-driven one-command builder additionally accepts
--w01-qr-sources-dir for Phase24Q/R (2 new bounded original-reference W01
semantic C sources), requiring both earlier pinned source sets. It compiles
7 historical profile modules and 8+3+2 W01 W2 sources freshly with SDCC
4.5.0 #15242; the two new 24QR object bytes are pinned independently by W01
Phase24Q/R original-reference evidence. The opt-in SDCC linker diagnosis now
uses 13 W01 objects and 3 pinned runtime provider RELs; it still fails on
exactly 4 absent HAL symbols and does not create/export a Native image.

The saved pipeline independently verifies 24 output artifacts and their three
distinct source manifests and archive/REL bytes. Legacy 11-object command
and historical registered output remain unchanged. Actual two-run, strict
negative-control and regression evidence is recorded in
release/handoffs/2026-12-04-W08.50-full-native-13-source-build.md.

## W08.51 — fourth pinned Native W2 source set, 14 actual modules

An opt-in --w01-short-sources-dir adds original-reference W01
Phase24T short-primary command-preparation semantics to build-source,
requiring all previous source groups. This independently checks W01's
exact source Git blob and small-model SDCC target REL fingerprint,
then compiles it twice and archives the object separately. The complete
one-command real-original build now runs ten historical reference profile
reconstructions, compiles all seven registered modules and 8+3+2+1 W01
W2 target modules, checks and saves 27 exact artifacts, and optionally
performs the actual incomplete 14+3 SDCC linker diagnosis. Legacy source
sets and their original outputs remain untouched.

Four HAL imports still remain unresolved. Source semantics of 24T were
derived from bounded original reference; neither simulator nor this
source-driven assembler proves silicon MMIO/interrupt behavior. No physical
target image, placement, export, hardware or release. Actual two-build
evidence and negatives are in
release/handoffs/2026-12-04-W08.51-four-native-source-sets.md.

## W08.52 — fifth independently pinned Native source set and verified provider graph

The full original-driven build-source supports opt-in --w01-v-sources-dir:
original-reference W01 Phase24V B2EA/D4B3/D724 command staging, after the
previous four source sets. It recompiles 15 (8+3+2+1+1) Native W2 semantic
sources twice each using pinned SDCC and verifies their separate REL and
library member SHA256; the seven historical modules and ten registered
profile reconstructions are preserved. Every complete build emits 30
strictly verified source/profile/native reports; no firmware image is
exported. The actual SDCC linker with 15 Native and three real runtime
RELs still fails on four absent HAL definitions, as required.

New pure native_binding.py constructs an actual per-source-object relocation
symbol graph from the SDCC REL definition/reference records. It distinguishes
internally defined symbols, exact pinned runtime member providers and
unbound HAL, preserving every importer and refusing duplicate/missing
definitions, unexpected imports, substituted runtime library members or
falsified HAL closure. Native source_pipeline embeds that graph in the
prelink report and pins its canonical SHA256 in the top-level pipeline.
The independent saved-artifact verifier reconstructs the graph afresh from
the saved REL bytes and independently checks the report, including
cross-report hash replay attacks. A symbol-table reference is one per source
object, not an instruction/call frequency. This is not a HAL implementation
or C ABI/stack/physical placement proof.

See release/handoffs/2026-12-04-W08.52-native-binding-evidence.md for exact
original-driven two-run results, negative controls and owner dependencies.

## W08.53 — real SDCC caller-side HAL ABI evidence, not a HAL provider

The full original-driven build-source supports opt-in
--capture-native-abi with all five pinned W01 sets and --probe-native-link.
The same real SDCC4.5.0 model-small -c pass emits and independently
reproduces 15 actual .asm listings, stored as w01_abi_<source>.asm.
Separate source/REL manifests pin exact assembly SHA256 and length.
New pure native_abi.py checks 15 exact pinned original-source compiler
assembly hashes, source/REL imports and actual HAL call/parameter forms.
Saved source_artifacts.py independently reconstructs this report from
saved assembler + actual RELs, refusing circularly rehashed forgeries.
No external HAL implementation, physical CODE placement, ROM/IRQ ABI
or firmware image is provided.

Actual compiler text contains 312 static HAL call/tail-branch sites:
three LCALL _jm_cread, 128 LCALL _jm_xread, 171 LCALL _jm_xwrite
and ten LJMP _jm_xwrite. All selected sites have a visible DPTR prelude
within the preceding 24 raw ASM lines, and there are exactly 181 MOV
_jm_xwrite_PARM_2 writes for 181 static write sites. These static
textual witnesses are not verified executable per-path dataflow or
hardware calls, do not prove physical callee-side ABI or real MMIO.
The opt-in builder emits 46 exact research-only files; two complete
original-driven builds are byte-identical across all 46.
Technical handoff and original negative controls:
release/handoffs/2026-12-04-W08.53-compiler-caller-abi.md.

## W08.54 — independently pinned original W2 CODE append-only no-fit

The full original-driven build-source supports opt-in
--audit-w2-append-tail, requiring --capture-native-abi with all five
original-reference W01 target groups and --probe-native-link. The
new pure native_placement.py consumes all 15 independently verified
real SDCC REL CSEG areas, along with an exact Git-blob-pinned copy
of GHIDRA original bounded W2 CFG CODE evidence at
patches/evidence/w2_ghidra_cfg_original_window.json. Original CODE
window 0000..DF64 = 57,189 bytes (SHA256
2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54).
A single 65536-byte 8051 logical CODE space has AT MOST 8,347
remaining bytes after preserving that window. Actual unlinked
15-object CSEG sum is 9,090 bytes. Thus append-only preserving
the entire GHIDRA original W2 CODE window **does not fit by at least
743 bytes**, before HAL, runtime or startup.

Important: the GHIDRA 57,189-byte bounded window does NOT prove that
remaining CODE is unused; this is an optimistic theoretical bound,
NOT a safe physical free tail or a full-original archive. It only
eliminates this layout, not all relocation, replacement, banked or
linked alternatives. None is physically qualified. Saved output
contains independently checked native_w2_tail_capacity.json and
the main pipeline source pins. Two actual original-owner full builds
persisted 47/47 byte-identical research reports; no firmware.
See release/handoffs/2026-12-04-W08.54-original-w2-code-tail-no-fit.md.
