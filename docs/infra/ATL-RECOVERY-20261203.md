# ATL recovery — 2026-12-03 (#17)

Research-only environment, not firmware qualification. Existing sandbox `orico-infra-lab` was Running/Ready and commands executed successfully. Free plan returned one concurrent sandbox, one hour max run, no EBS entitlement. Disposable workspace, not a backup. Cross-chat access not verified; if the sandbox is absent from your ATL list, report the exact error to #17 and use owner-local/offline fallback. Do not start duplicate compute, stop/restart shared compute, or install shared packages concurrently.

## Checkpoint worktrees

All under /workspace/orico-lab/worktrees, detached at exact commits:

| Directory | Commit | PR |
|---|---|---|
| w01 | 426a01a740a3f69d1535d9b00d33c1b37feeaa66 | #14 |
| diag | 426a01a740a3f69d1535d9b00d33c1b37feeaa66 | #14 |
| emulator | 8bf12e77e56c54e555493c44c829572a8b6bd422 | #16 |
| w05 | 63950e1c9be64cf42cf509d1a61dba9f8207a1be | #11 |
| w07 | 86bf70e6019388d5a821d055bfa9963be3306ea6 | #21 |
| w08 | f00db7d7b5f867e643b2862644b45535073d898e | #10 |

Before editing verify live remote branch, local status and current handoff. Do not reset another tree. W01 and DIAG share remote branch but own separate paths; coordinate pushes without force. W01/DIAG had 19 CSV differences attributable to EOL normalization (ignore-space-at-eol diff empty); do not commit normalization noise. Keep generated files separate. Do not mistake pinned detached trees for current branch heads.

## Recovery recipe

Only in a new authorized disposable environment, with sufficient budget and no active users: use Linux with Python, GCC, Git, Make; install Debian packages with administrator-approved apt-get: sdcc sdcc-ucsim clang cmake rustc cargo unzip xz-utils. Versions observed below; package repository versions may change. Do not run these installs in a concurrently used environment. Fetch exact checkpoint SHA from the authorized repository and use git worktree add --detach for each directory, never overwrite a dirty directory. For newer work, read current main AGENTS.md/WORKSTREAMS.md and live PR heads. Ghidra/JDK restored separately, verify pinned vendor checksums per W07 handoff; avoid sharing mutable project directories or profiles. No original/decoded images in Git or public CI.

Observed tools: Python 3.13.5, GCC 15.2.0, Make 4.4.1, Clang 19.1.7, CMake 3.31.6, SDCC 4.5.0, uCsim 0.8.15 (ucsim_51, not s51), Rust/Cargo 1.85.1, Ghidra 12.2 PUBLIC, Temurin JDK 25.0.5.1. Ghidra directory /workspace/orico-lab/toolchains/w07/ghidra_12.2_PUBLIC and JAVA_HOME /workspace/orico-lab/toolchains/w07/jdk.

## Actual verification

- emulator: python3 -m emulator.tools.build --test exit 0, 117 Python tests PASS.
- diag/research/boot/diag: python3 -m unittest test_diagnostic_decode test_trace_adapters test_diag_session test_uart_timing exit 0, 15 PASS, 1 SKIP.
- w08: python3 -m unittest discover -s tests -p test_offline.py exit 0, 7 PASS.
- w07/tools/ghidra-jms56x: python3 test_code_data_audit.py exit 0, 10 PASS, 5 SKIP (no pinned evidence supplied).
- SDCC compiled minimal mcs51 test, ucsim_51 loaded it, Rust hello-world compiled and ran.
- Local logs /workspace/orico-lab/logs, disposable; results summarized here. No new firmware execution claim. W01/W05 full tests not run. Original SPI and Phase16 archive not restored; obtain only authorized owner-local inputs and verify hashes per ARTIFACTS.md. Hardware work forbidden without separate approval.

## Resume policy

One shared sandbox only while account permits, schedule heavy tasks sequentially (2 CPU, about 2.1 GiB RAM). Commit code, sanitized tests and handoffs to existing PRs before compute expires. No guarantee of persistence or cross-chat visibility. Prefer local tooling or existing offline CI for synthetic tests, without transferring private artifacts. Do not claim that comments are delivered to or executed by another chat. Coordinator note: https://github.com/Delliaf/ORICO_3259C3/issues/17#issuecomment-7361528603.

## Restart at 2026-12-03 00:17 UTC

ATL returned Stopped despite $0.719959 remaining credit. Free plan max run 1 h; exact stop cause not exposed. Started the existing sandbox, now Running/Ready. Workspace was empty after restart; previous uncommitted local files and private inputs are not restored. Recreated six detached worktrees under /workspace/orico-lab/worktrees from live PR pins:

| Directory | Commit | PR |
|---|---|---|
| w01 / diag | cac7e1d25558f1b44ccfdbb140430cf75dd0f4e4 | #14 |
| emulator | 9610ebef7b4410d986a5e942f87f10ea8f09e67f | #16 |
| w05 | b16485cd6cae9cf2b1f73f7d5c65920cda004b40 | #11 |
| w07 | 4dd9342b01b90df5a4b357ac7afd77bae39beb7f | #21 |
| w08 | 00d9a694b8d74f00317a625eef90fac10de2bd32 | #10 |

Restored apt tools and ran W07 bootstrap-isolated.sh at pinned head into toolchains/w07. JDK/Ghidra SHA256 verification and all three SLEIGH profile installations PASS. Ghidra test_code_data_audit.py: 10 PASS / 5 SKIP (pinned evidence absent). Emulator python3 -m emulator.tools.build --test: 130 PASS, exit 0. No new independent original-firmware Ghidra/native comparison, no hardware test. For Ghidra set JAVA_HOME=/workspace/orico-lab/toolchains/w07/jdk and use /workspace/orico-lab/toolchains/w07/ghidra_12.2_PUBLIC. Keep individual outputs separate. Recheck live heads before editing. Save bounded checkpoints before 1h stop; do not assume persistence. Current storage disposable; default EBS Pending, plan entitlement zero. Do not autonomously restart from workstream chats or transfer private inputs to public CI.

## Restart at 2026-12-03 09:38 UTC

Reported W07 dispatch failure in #17 comment 7364286164 at 01:23 UTC. Coordinator observed Stopped, ready=false, probe did not dispatch; credit $0.639919 remaining, not exhausted. Existing sandbox restarted, workspace empty; restored six detached trees at live PR heads:

| Directory | Commit | PR |
|---|---|---|
| w01 / diag | 8143e99d8f24aa8393cf6cc555e3cb2ed6267caa | #14 |
| emulator | fdb452a5a13a5bee858aa762e7b03b9e79056524 | #16 |
| w05 | c76d02a11a166d14575cc8366a5d54496fb364bc | #11 |
| w07 | 57226abaca4d5c072ca00249768681d853cfad78 | #21 |
| w08 | b216c487bacf16ff210628dc8c9d330964755ab9 | #10 |

Same paths and bootstrap as previous recovery. Ghidra/JDK SHA256 PASS, all three SLEIGH profiles installed, apt tools restored. New Ghidra smoke 10 PASS / 5 SKIP (no pinned evidence); emulator 136 PASS, 23.257s; verified 09:41:38 UTC. No replay of old request 569c41ceed804cbca77b97d72540ffc6. No original-firmware comparison or hardware test. Prior ephemeral data not recovered. Remote PR heads canonical. Free-plan lifetime 1h; expect expiration around 10:38 UTC if not stopped earlier, not a guaranteed uptime. Save checkpoints promptly; no paid resources, lifecycle changes by workstreams, or automatic cycling to defeat limits.
