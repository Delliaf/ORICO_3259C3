# TASK-17-003 — independent source-only execution follow-up

2026-12-03. Owner requested actual fresh SDCC and remaining infrastructure checks. Scope recorded in [#17 comment 7377954422](https://github.com/Delliaf/ORICO_3259C3/issues/17#issuecomment-7377954422). Existing PR34, no new task ID. Previous proposal retained at 4d66537f936d7ae4299df5da7a9e1e0af267b853. No technical branch or main edits. No workflow edit, manual CI dispatch, paid resource, private inputs, output firmware/module bundle or hardware action. Existing automatic CI may run on documentation publication.

## Exact execution inputs and environment

W08 source 981c6cbc454f03fcb9bb526ab9ed8182e044f0b5, GHIDRA e505d86ba85b197606e73c9a4ef68ad0a4d35a93, W01 RPM standalone three source files at edc40d655028050823aa22f9f32a16ce6048cdc3, main governance/schema 264ea87d55708a80ae27e805af9732f2f440b2c8, INFRA 4d66537f936d7ae4299df5da7a9e1e0af267b853, LEAD b0455e395eac9fad212d57fd93871831bb8e0db6. Local ChatGPT container had GCC/JDK21 but no SDCC/cache; GitHub DNS unavailable. Existing CI did not contain approved specialized compiler step. One bounded ATL session used with existing free balance, from Stopped. Isolated /workspace/infra-task17-003 only, no six-environment restoration. GitHub metadata trees of five exact refs checked: no forbidden path suffixes/local paths or symlinks, nontruncated. Executed trusted main coordination/guard.py against each checkout before research tests, all five PASS. W08 and old INFRA branches do not contain this main guard; first direct invocation failed, corrected with main guard. Path check is not content isolation. No resource/archive refs fetched. Only three exact source files fetched for W01; hash verified before compiling. Python3.13.5, GCC15.2.0, JDK21.0.13.1 (Debian), jsonschema4.19.2 (Debian). Source-only tests set GITHUB_ACTIONS=true locally; NOT hosted GitHub Actions execution.

## Fresh target compilation

First attempt: python3 -I -B patches/native/ci_compile.py build --download-packages. Exit1 network unreachable after environment cleanup. Correction without changing source: download the two public pinned packages separately with approved network environment, verify exact SHA256, then use offline --package-cache:
- sdcc_4.5.0+dfsg-1_amd64.deb: 81dfc9e3d469b11c3465a6ebae7034679b845f4a7de4435afb3a2e974abc1ff3 PASS
- sdcc-libraries_4.5.0+dfsg-1_all.deb: 3693c67f573663d400d95a2bad8d41ba1047decb608f4ee61d9d2e2fa96046a7 PASS

Command: python3 -I -B patches/native/ci_compile.py build --package-cache /workspace/infra-task17-003/debs (clean environment, bounded 300s, no --output). Exit0. Actual SDCC 4.5.0 #15242; runner verifies 13 source blobs from 31bbf4a7bef5fabf02982e8b9f9a73f63079d542 and both package hashes, compiles/links each of seven registered modules twice in separate temporary directories, compares code and reports and exact expected SHA256. Actual summary SHA256 6d7fb266d69a047ebbaff3db1f86e7f48d2dc385d91921d0a2cfd184e8da4e02.

| Module | Compiled SHA256 |
|---|---|
| status_dispatch | 23395c8c7a8633547f31b3a0720baf6e44bfa5946a60e2869f456d1f2a414c9e |
| event_scan | e11917639948f6b46db153236df981bc2e357ae1ce7567ef00d00f7d74b0bf3b |
| carry_zero_ca3c | 0c9b6c767ff9eb9e67dec29a5dd9bdf8c61bb2a5d63cd850b2258c04004b292b |
| carry_zero_caa2 | 0c9b6c767ff9eb9e67dec29a5dd9bdf8c61bb2a5d63cd850b2258c04004b292b |
| startup_acd0 | bb132bde30a7627d71d302ad494537b546e6af879e291f876088125762dafdd7 |
| startup_a999 | 2f1a53554f307686c92e0a2a2682282bcd39dae7588b0a4f214355de26914f3f |
| startup_a5d4 | 24d92d858fe6c748e93500ba44ae916a72a1d583202c7c1195ce8e087bb92c3f |

7/7 modules, 14 fresh compile/link invocations, exact matches. No original input; no packed image, uCsim fresh execution, actual full registered qualification, hardware or release. Three W1 modules remain report-only and four W2 experimental scope unchanged. This is reproduction of source-only target compile, not independent semantic oracle or F05 closure.

## Other actual source-only checks (exit0)

| Command (pinned checkout) | Actual | Result SHA256 |
|---|---|---|
| python3 -B patches/ci_safe.py | 116/116 PASS, 6+21+89, no skip/fail | 1d30d3493ed0763c2bb60a83abd3e534bd1f5b8c8a52393265b0d0a12c17d338 |
| python3 -B -m unittest discover -s patches/native -p test_ci_compile.py -v | 5 PASS | 1541fd2fe0313de55fff606dccb9350420319f0f71dd69de1f7c34bba2ea5903 |
| python3 -B patches/nas_build.py selftest | 11 PASS, 5 intentional private-input SKIP, 16 total | e89ac609f1b531095e4a4eaee577dade4f8aa078710933901fed14c06dc9fe1e |
| python3 -B tools/ghidra-jms56x/test_qualify_local.py -v | 7 PASS | 65172fea0b0f297c9c87e6eebca85cdb7822ccf2d85a66cb219491e545e03aba |
| python3 -B tools/ghidra-jms56x/qualify_local.py --synthetic | 36 files matched, 3 groups PASS (11+9+19 checks) | e09adf3ff8caf421296b62ba9ad776c702402f01a7e3538f77fa6fd7aa3bc1cc |
| gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic jm_rpm_policy23.c test_rpm_policy23.c; run executable | 262144 Word217 values,20 fault cases,767 mode/mapping cases; isolation/saturation and capture/published failure PASS | 5ee899b2d30e16800a73af880627f6be810d1ffeafe53cdffaa3feb75f014c09 |
| gcc -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer jm_rpm_policy23.c test_rpm_policy23.c; run executable | same exact stdout as strict build, no sanitizer failure | 5ee899b2d30e16800a73af880627f6be810d1ffeafe53cdffaa3feb75f014c09 |

Only synthetic and standalone policy tests; no new real Ghidra API/headless comparison. Actual private input cases NOT RUN. W01 source-only policy not machine patch or hardware type proof.

## Draft 2020-12 metadata validation

Actual jsonschema 4.19.2 Draft202012Validator.check_schema + iter_errors against exact main schema blob 4367015dd9678f36f414a94432548b7c863ea400. Six records in pinned checkouts (INFRA resume/result, LEAD resume, W08 resume, GHIDRA prior resume/result), all PASS; six negative controls (role, invalid checkpoint, schema version, missing next_action, invalid result status, invalid baseline) rejected. Log SHA256 8c5ad60ed15bd6af2652499bbf1d798e54514318f69dde023a8bd2494b4e9398. Additional 16 exact read-back records: byte Git blob hashes checked before validation, all PASS. Initial oversized connector payload refused; bounded chunks and separate calls completed. Aggregate log SHA256 cab909428709eb8553a732aee9fa434c4a2224b6f57e69cbde66006e06ad342b.

| Exact commit | Records |
|---|---|
| 26a00fb7e1c738403c8bc854ac674b5d18a7a23a | INT state and result (2) |
| d45d2741aadaa395e822f693bda569d4b4da49f1 | AUDIT state, result, two reviews (4) |
| 4a51d5c241f683bfeff8e4289d0fa41a94910ad2 | EMU resume/result (2) |
| d99e58b20a452b5434bd2f6a54d0fc5a3beaf4d9 | W01 resume/result (2) |
| 96537efa32236f4ca19a26aa77b659a65e9a9f90 | DIAG resume/result (2) |
| 586958adedfb9f92167384d2c6d38df42294c9a3 | CLASSIC resume/result (2) |
| 84a6effa1644bb1a8d2471f6710d1f8f7454f523 | GHIDRA newer resume/result (2) |

22/22 sampled records pass full structural schema, 6/6 invalid controls rejected. Includes two GHIDRA snapshots; not 22 roles or all live/historical records. Full semantic registry/link/ancestry validation, independent audit, actual new-chat recovery drill NOT RUN. Reported scoped AUDIT blockers unchanged. No edits to others' records.

## CI implementation handoff

Observed W08 and INFRA old offline.yml blob 61364097d74f05aac5e41047843557775679edc1; main/GHIDRA new blob 52ac39a4ab4ed57633570b77c439443d864630db. Must reconcile existing workflow versions with LEAD/workstream owners before activation; simply changing main does not update diverged active branches. Concrete minimal future changes: preserve existing job/required checks, move tracked-path guard before execution, checkout persist-credentials:false, preserve contents:read; leave integration behavior unchanged; add bounded specialized PR-only source checks for W08/GHIDRA on reviewed branch/pin and relevant changed paths, avoid duplicating annotation standalone test, no blanket test discovery or silent count drift. Keep push baseline; do not make new jobs mandatory until measured/reviewed. Source-only compile uses externally verified pinned package-cache, no artifact output; separate compiler event/step only if agreed, not per generic push. Use 10 runner-minute pilot cap, 15 for separate compiler trial proposed. No new workflow or schedule; avoid archive checkout, no private paths, no broad cache. Actual compile success establishes feasibility and removes original "fresh SDCC NOT RUN" blocker for these seven exact modules only. Hosted runner compatibility and actual activated CI change NOT RUN. Need LEAD task revision/approval for workflow edits; owner request covered actual source-only execution, no self-closure. Preserve all technical gates and scope.

## Resource use

ATL started once with $0.559879 remaining; $0.551030 remaining at intermediate read (spent $0.008849 at that point). No paid resource. Logs temporary; this report preserves sanitized counts, exact hashes and source pins. Stop only after checking no other work, record final lifecycle/budget separately. No background work. 
