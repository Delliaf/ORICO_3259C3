# TASK-17-006 — persistent owner-provided compute route

2026-12-03. INFRA, existing PR34 and Issue17. [Reservation](https://github.com/Delliaf/ORICO_3259C3/issues/17#issuecomment-7383347972), [claim](https://github.com/Delliaf/ORICO_3259C3/issues/17#issuecomment-7384565026). Consume TASK-17-005 at d5b7f33bb1767f717a793d81c4ccc604a91e0838: full 52-record validation, 46 pins, 201 aliases, 161 Python/598884 native C checks and earlier Ghidra synthetic result remain exact-pinned evidence. No repeated historical suite, no firmware change, no audit blocker closure.

## Decision and constraints

Owner provided a persistent Linux VPS via Termalin; initial 1GiB host was assessed read-only, second host with 4GiB RAM/40GB provisioned disk was explicitly confirmed for the lab. Actual shell access verified using existing Connector. Server alias is provided directly to roles by the owner; do not publish IPs, credentials or Connector IDs. This is the preferred source-only interactive compute route. No additional resource purchase by INFRA. Provider's server charges are outside INFRA control; owner already provided it. ATL at last check Stopped, $0.460318 included credit remaining, overage false, one concurrent sandbox, one-hour lifetime, 0GiB persistent block entitlement, 1GiB object storage. Do not start it to hand off idle capacity; request-specific reserve only. Object storage cache not used because persistent server removes need for repeated public tool download. Existing public-tool sources are verified; no proprietary originals/decoded images, raw private diagnostics, credentials or generated firmware uploaded. No public self-hosted GitHub Actions runner registered on owner server.

| Route | Permitted scope and tradeoff |
|---|---|
| Existing hosted offline.yml | Ordinary approved source-only checks. Current main blob 52ac39a4ab4ed57633570b77c439443d864630db; integration step contains native build and cross-stream checks but only integration refs. Prior known guard ordering and divergent workflow prerequisites still apply. No new workflow, dispatch, broad checkout or private data. |
| Persistent owner-provided Termalin Linux host | Default interactive source-only build, synthetic analysis, tool availability, independent bounded tests when required. Reuse shared tools, separate paths, cooperative lock. No one-hour ATL deletion. No guarantee of host uptime or cross-chat Connector availability. |
| Owner-local Linux/WSL | Original-dependent mode6, native vs Ghidra original comparisons and private projects only with existing exact identity gates and separate authorization. Not newly tested or provisioned here; no private transfer authorized to the VPS. |
| Existing ATL | Stopped; reserve only if a concrete task cannot use permitted routes. No automatic cycling or idle compute. |

## Actual provisioning and verification

Ubuntu 24.04.5 LTS x86_64, 2 vCPU, 3.8GiB RAM, 38GiB ext4 root; initially 36GiB free. Created system account orico-lab (no sudo group), /srv/orico-lab mode750 with separate worktrees, scratch, logs, cache, locks and toolchains. Added 2GiB /swapfile mode600, swapon confirmed, existing /etc/fstab backed up to /etc/fstab.orico-before-swap and entry added; findmnt verification 0 errors, regular-file/systemd-reload warnings. No reboot test. No SSH, firewall, Zabbix, Connector or unrelated service changes. At final sample 16:44:49 UTC 30GiB free, 3.3GiB RAM available, 2GiB swap unused, zero failed units.

Installed Ubuntu packages gcc g++ make libc6-dev clang gdb cmake ninja-build sdcc sdcc-ucsim rustc cargo python3-jsonschema python3-venv unzip time ca-certificates, no full OS upgrade. Installed versions: Git2.43.0, Python3.12.3, GCC13.3.0, Clang18.1.3, GDB15.1, CMake3.28.3, Make4.3, Ninja1.11.1, jsonschema4.10.3, Ubuntu SDCC4.2.0 and s51 0.6.4. Do not infer bit-identical output to ATL GCC15.2/Python3.13 or equate old s51 to ucsim_51 0.8.15. Additional exact uCsim installation request returned BUSY 75 before work started; no duplicate retry or claim of current 0.8.15 availability.

Exact prior W08 Debian SDCC4.5.0 package cache downloaded once into /srv/orico-lab/cache/sdcc-4.5.0; package hashes:
- sdcc_4.5.0+dfsg-1_amd64.deb 81dfc9e3d469b11c3465a6ebae7034679b845f4a7de4435afb3a2e974abc1ff3
- sdcc-libraries_4.5.0+dfsg-1_all.deb 3693c67f573663d400d95a2bad8d41ba1047decb608f4ee61d9d2e2fa96046a7
Both checked PASS; isolated extracted SDCC binary runs and reports 4.5.0 #15242. Use the existing W08 ci_compile.py --package-cache path only when new source/tool evidence requires fresh compilation; the seven previously confirmed module builds were not repeated. No global Debian package install. Isolated Rust/Cargo 1.91.1 via official rustup distribution, installer SHA256 checked against its official checksum, clippy/rustfmt requested, rustc/cargo versions confirmed. System Rust1.75 retained separately.

One shallow bare repo at /srv/orico-lab/repo.git; six detached role paths plus main, from exact sampled refs. Connector tree precheck nontruncated, no forbidden path patterns or symlinks, main guard passed all seven checkouts before running research code. Path check not content/security isolation. Only source refs fetched, no resources/archive refs, no credentials required for the source refs.

| Role | Path relative to /srv/orico-lab/worktrees | Exact checkpoint |
|---|---|---|
| EMU | emulator | fa91e34c11c5736a92b69d5e088dd8032ccd0ac3 |
| GHIDRA | ghidra | 89c5fb6f2e01e77ae4843e5ecdb3c517fc4d6a15 |
| W08 | w08 | 981c6cbc454f03fcb9bb526ab9ed8182e044f0b5 |
| CLASSIC | classic | 46c4bbc90d59c324648a69b79e4d373b7407a654 |
| W01 | w01 | 545fd2f642801f2ed9ef6265773432dd569aa29f |
| DIAG | diag | 545fd2f642801f2ed9ef6265773432dd569aa29f |
| Main guard/schema | main | e73035309c735eea787b1fc9749a9687d38c2a65 |

Ghidra 12.2 PUBLIC/JDK Temurin25.0.5.1+2 installed under /srv/orico-lab/toolchains/ghidra-12.2 via exact source bootstrap-isolated.sh f9ede8587996bd90dd3a19b23803e199f7b5ef8c and five installer pins from previous TASK-17-005 (unchanged at sampled GHIDRA head). Both upstream archive hashes PASS (JDK 760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0, Ghidra 2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67). All eight SLEIGH profiles installed and present. Actual HeadlessAnalyzer synthetic 2-byte import with W2 ALU/default, no analysis, max-cpu1, fresh scratch, exit0; log digest 4b16cd6202aa8787b8ef1862191883062659ea58c3121023f877d9a0774310d3. New host availability smoke only, no historical behavioral suite or real original. A second Ghidra toolchain directory was observed on the host; not modified or removed by INFRA; use canonical path above.

EMU fresh host library only, no --test, because new OS/compiler/host: orico-run emulator python3 -B -m emulator.tools.build --cc gcc, exit0; ELF x86_64 .so, sha256 f83759783ef878b858a62c9acc3b4603816293867e33d9f275bb4c3f590fc597. ctypes.CDLL load PASS. No behavioral equivalence claim, retain previous exact full regression evidence. Python Draft202012Validator import works; no repeat of the 52/22-record staging checks. No target firmware image, hardware, real mode6, G3-G6 or independent original qualification.

## Routine operations (no reinstall)

Root-owned /usr/local/bin/orico-run (0755, SHA256 bca06cf22c40b7af0d35449d6c3884e6b7a70e65afca1dc4fbcc11cfeb932360) switches root Connector calls to orico-lab, selects named role cwd, provides separate HOME/TMPDIR/scratch, clears inherited environment, sets canonical JAVA_HOME/GHIDRA_HOME/Rust and SDCC cache, nice10/ionice idle-low priority, 900s timeout +20s kill grace, one shared nonblocking flock. Default 1GiB Java heap; use max-cpu1 for headless. Lock contention explicitly tested: nested call returns75. No queued waiting or idle runner. This is cooperative operational isolation, not a security sandbox: roles share a Unix account and bare Git object store; no access to private input data; do not bypass wrapper or touch others' checkouts. Connector itself retains root access but project commands must use wrapper, root reserved for INFRA authorized maintenance. No new system services, schedules, inbound ports or SSH credentials.

Examples for Termalin ssh_exec/job_start on owner-confirmed host:
    orico-run emulator git rev-parse HEAD
    orico-run ghidra sh -c 'javac -version; test -x "$GHIDRA_HOME/support/analyzeHeadless"'
    orico-run w08 sh -c 'test -d "$ORICO_SDCC_CACHE"; sdcc --version'
For >60s bounded job use Termalin job_start and job_status, keep result/log in role scratch, checkpoint sanitized metadata to GitHub. Exit75 means another job holds lock: do local documentation/analysis work and coordinate a later bounded call; do not poll continuously or start ATL. Exit124 means timeout; inspect existing results before splitting/retrying. Do not pass original files. Verify exact live PR ref before work; if new commit, use reviewed new detached worktree/coordinate pointer with INFRA, never reset existing worktree or edit another role. GitHub is authoritative and worktrees are not a substitute for commits. No direct GitHub write credentials provisioned on VPS: existing GitHub connector remains publication route. No full restore/reinstall on every chat. Server can remain idle (no lab workload/ATL cost); user controls existing VPS billing and power.

Reproducibility: if owner replaces host, install listed distro prerequisites, provision unprivileged user/scratch and swap as applicable, fetch exact reviewed source refs with guard, run pinned GHIDRA bootstrap + alias/ALU/b0 installers once, restore pinned public packages and Rust, install reviewed orico-run.sh in root-owned path. Verify tool presence, native library load, and tiny synthetic headless only if host changes. Current host persisted on ext4; reboot survival not yet empirically tested; no destructive test. No additional purchases, no automated restarts. Cross-chat attachment still requires explicit actual confirmation from EMU/GHIDRA. Prior AUDIT blockers unchanged; submit to LEAD, no self-closure.
