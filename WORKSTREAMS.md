# Workstream synchronization — current checkpoint 2026-12-03

Coordinator [#17](https://github.com/Delliaf/ORICO_3259C3/issues/17). [Current checkpoint inventory](coordination/current.json) is a dated index of observed handoffs, **not an integrated source tree or release**. The historical [integration manifest](coordination/manifest.json) remains unchanged for reproducibility. Use live PR heads before each task; do not reset/rebase or change scope solely because the index changed.

## Standing owner authorization — trusted project laboratory (2026-12-04)

[OWNER authorization in #17](https://github.com/Delliaf/ORICO_3259C3/issues/17#issuecomment-7392718112) applies to all project roles. The permanent host `ams-1-vm-xix1` is an authorized trusted private research environment for this project. Within existing legitimate project tasks, roles may process and transfer owner-provided originals, firmware backups, research archives, generated code, private Ghidra projects, diagnostic inputs and test outputs into their assigned private laboratory storage, and perform authorized local analysis, builds, simulation and testing. Separate repeated owner consent is not required merely to process these project inputs on that host. This supersedes older session-specific source-only and owner-local location restrictions for this named lab, not restrictions on publication, hardware or release. INFRA coordinates verified private input routes; record hashes and provenance, preserve original inputs read-only, use assigned worktrees and the [approved runner](https://github.com/Delliaf/ORICO_3259C3/issues/17#issuecomment-7385763224). Existing resource, ownership, independent review and release rules remain. Do not copy closed inputs, credentials, personal identifiers or raw prompts to public Git, CI, issues, or unrelated external services. Trust is owner authorization of the research environment, not a security certification or permission to bypass resource controls, act on unrelated systems, modify production devices, flash hardware or override audit gates. This authorization remains applicable to replacement chats until the owner changes it.


## Standing owner publication clarification — open project materials

[OWNER clarification recorded in #17](https://github.com/Delliaf/ORICO_3259C3/issues/17#issuecomment-7392958918): all roles may routinely publish and reuse owner-controlled, non-sensitive project sources, documentation, tests, research results, reproducible tools and legitimately redistributable materials in GitHub within their existing ownership. Firmware-related research and processing on a private host do not make an otherwise open material confidential. No repeated owner permission is needed for routine publication of these open materials. Preserve provenance and applicable licenses; an already accessible third-party file is not proof of republication rights. If rights are uncertain for a particular input, retain that input in the authorized lab and document the specific uncertainty rather than imposing a blanket restriction on all open materials. Keep credentials, personal identifiers, private conversations, sensitive diagnostic data and genuinely nonpublic or non-redistributable third-party inputs out of public Git/CI. This clarification does not change independent review, CI guards, resource limits, G0–G6, formal audit blockers, physical-operation permissions or firmware release/export gates. Publication of open research is distinct from qualification or permission to install firmware.


**Owner-confirmed current collection:** [OWNER confirmation](https://github.com/Delliaf/ORICO_3259C3/issues/17#issuecomment-7393057288) reports that all current project materials have been checked and are open. Roles may rely on that confirmation for ordinary reuse and publication of open research in their assigned scope, without repeating blanket confidentiality or owner-permission checks. Preserve applicable attribution/distribution terms; record a specific new conflict or newly acquired material separately. This is owner-reported verification, not an independent license audit. Privacy protections for personal data, credentials and private communications, and technical review/firmware release gates, are unchanged.

| Active stream | Issue / PR | Observed head | Checkpoint / next |
|---|---|---|---|
| W08 | #8 / [#10](https://github.com/Delliaf/ORICO_3259C3/pull/10) | [981c6cbc454f](https://github.com/Delliaf/ORICO_3259C3/commit/981c6cbc454f03fcb9bb526ab9ed8182e044f0b5) | W08.32. Retain seven exact source-only compile results; continue builder reliability, profile separation and scoped qualification as prerequisites permit. |
| W05 | #5 / [#11](https://github.com/Delliaf/ORICO_3259C3/pull/11) | [46c4bbc90d59](https://github.com/Delliaf/ORICO_3259C3/commit/46c4bbc90d59c324648a69b79e4d373b7407a654) | F05 acceptance contract; bounded evidence. Prioritize data integrity and safe recovery evidence, use shared dependency results; no affected promotion until audit blockers close. |
| W01 + DIAG | #1 / [#14](https://github.com/Delliaf/ORICO_3259C3/pull/14) | [545fd2f64280](https://github.com/Delliaf/ORICO_3259C3/commit/545fd2f642801f2ed9ef6265773432dd569aa29f) | W01 J3w / DIAG 7k. Prioritize shared data-integrity and identity evidence; DIAG preserve bounded observations and only propose specifically authorized checks. |
| W07/emulator | #15 / [#16](https://github.com/Delliaf/ORICO_3259C3/pull/16) | [4a51d5c241f6](https://github.com/Delliaf/ORICO_3259C3/commit/4a51d5c241f683bfeff8e4289d0fa41a94910ad2) | UART epoch; native qualification pending. Coordinate permitted reproducible environment once with INFRA; independent validation within defined scope, no duplicate historical work. |
| W07/Ghidra | #20 / [#21](https://github.com/Delliaf/ORICO_3259C3/pull/21) | [84a6effa1644](https://github.com/Delliaf/ORICO_3259C3/commit/84a6effa1644bb1a8d2471f6710d1f8f7454f523) | Bounded CODE observation; historical replay complete. Use prior evidence, target missing contract/coverage evidence; coordinate qualified tool availability with INFRA. |

W01 and DIAG share PR14 but retain separate owned paths. W05 Classic, W08 Native/Hybrid, emulator and Ghidra continue on existing branches. No combined qualification; CODE-as-data reads can expose modified instructions; no hardware/release approval.


## Operational coordination after ADR-0003
See [CURRENT_BRIEF](docs/architect/CURRENT_BRIEF.md) and [#17](https://github.com/Delliaf/ORICO_3259C3/issues/17) for accepted review deliveries, two ready follow-up tasks and the four scoped blockers. INT/AUDIT do not gate routine research. INFRA coordinates shared tooling once. No global waiting, no target/profile promotion implied. Previous index is preserved at [8b14fbff2c18](https://github.com/Delliaf/ORICO_3259C3/blob/8b14fbff2c18f6a0a738ad2eaafa80e5a4ce239b/WORKSTREAMS.md).

## Accepted historical research in main

- PR #9 (W04), merge 652597388731: 1044 + 5376 bounded checks PASS. Technical issue #4 remains open.
- PR #12 (W02), merge f8809bc15bbe: 900 bounded checks PASS. Technical issue #2 remains open.
- PR #13 (W01 early), merge c55a090a2404: 10 decoder rejections and 3 byte spans reproduced. Technical issue #1 remains open.

Reference intake issues #22/#24/#26 completed; their reports and archive pins remain accessible. W02 #2, W03 #3, W04 #4, W06 #6, common tools #7, coordinator #17 remain open. No new technical task reservation implied. See CURRENT_BRIEF for management task reservations. W06 [board identification](hardware/BOARD-20261203.md): owner reports physical JMS561U, likely 512KiB SPI; exact electrical wiring unknown; photographs/bench deferred.

## Branch policy

Main = accepted evidence, shared docs and safe tooling; active draft PRs = experimental work; integration/* = reproducible offline snapshots, not releases; resources/* = isolated archive, never merge. Merged branch refs retained for now; do not delete references used in handoffs or reset active work. A future unified integration snapshot must use pinned commits and joint tests, not automatic merging into main.

---

## Historical snapshot and external reference history (2026-12-02)


Coordinator: [#17](https://github.com/Delliaf/ORICO_3259C3/issues/17). [Machine-readable pinned snapshot](coordination/manifest.json). Active PR heads may advance; check live issue and PR before each bounded task. This index does not claim that a session is running.

| Stream | Issue | PR | Pinned head | Checkpoint / blocker |
|---|---|---|---|---|
| W04 | [#4](https://github.com/Delliaf/ORICO_3259C3/issues/4) | [#9](https://github.com/Delliaf/ORICO_3259C3/pull/9) | [7054865](https://github.com/Delliaf/ORICO_3259C3/commit/7054865681ff33fa59e364786c3957a1742c7557) | FLUSH gate, cache and FUA candidates |
| W08 | [#8](https://github.com/Delliaf/ORICO_3259C3/issues/8) | [#10](https://github.com/Delliaf/ORICO_3259C3/pull/10) | [a48115d](https://github.com/Delliaf/ORICO_3259C3/commit/a48115d59ed803dc58c475e83f676d034d610326) | Offline builder; W1 inner CRC integration pending |
| W05 | [#5](https://github.com/Delliaf/ORICO_3259C3/issues/5) | [#11](https://github.com/Delliaf/ORICO_3259C3/pull/11) | [787f707](https://github.com/Delliaf/ORICO_3259C3/commit/787f7075db9b2cf72ec6f4cabb891ec4d00784ed) | Sanitized incident; root cause and port isolation open |
| W02 | [#2](https://github.com/Delliaf/ORICO_3259C3/issues/2) | [#12](https://github.com/Delliaf/ORICO_3259C3/pull/12) | [f96adee](https://github.com/Delliaf/ORICO_3259C3/commit/f96adee94ecadf98b7c0583657082099d9b72eba) | Synthetic identity matrix; RPM provenance open |
| W01-early | [#1](https://github.com/Delliaf/ORICO_3259C3/issues/1) | [#13](https://github.com/Delliaf/ORICO_3259C3/pull/13) | [b99a1e9](https://github.com/Delliaf/ORICO_3259C3/commit/b99a1e95cc0ae7896105dedc4115851a827bcb62) | Historical pre-decode observations; superseded by PR14 for codec |
| W01 | [#1](https://github.com/Delliaf/ORICO_3259C3/issues/1) | [#14](https://github.com/Delliaf/ORICO_3259C3/pull/14) | [ef13b3b](https://github.com/Delliaf/ORICO_3259C3/commit/ef13b3b33b6c2e66b54626c4b31a0d10b224c133) | Phase16A/B; 362 global unresolved W1 MOVX, host models; target compiler blocked |
| W07/emulator | [#15](https://github.com/Delliaf/ORICO_3259C3/issues/15) | [#16](https://github.com/Delliaf/ORICO_3259C3/pull/16) | [efef63b](https://github.com/Delliaf/ORICO_3259C3/commit/efef63b5e3ddb0b6d5336c26baa075a906a6c629) | E2a explicit bus, experimental dual DPTR, replay; real SPI NOT RUN |
| W03 | [#3](https://github.com/Delliaf/ORICO_3259C3/issues/3) | — | — | UNMAP bounds/port/error path open |
| W06 | [#6](https://github.com/Delliaf/ORICO_3259C3/issues/6) | — | — | isolated rig/recovery and owner approval required |

Source snapshot: 7 research PRs, 277 changed paths, no duplicate paths or deletions in pinned trees. Not evidence of semantic compatibility. Integration snapshot target: `integration/research-20261202` (verify the ref exists before use). All research PRs remain independent and draft. See [ARTIFACTS.md](ARTIFACTS.md) and [shared/README.md](shared/README.md).

## Live updates
The table above remains a reproducible snapshot. [Current open PRs](https://github.com/Delliaf/ORICO_3259C3/pulls) and [offline CI job summaries](https://github.com/Delliaf/ORICO_3259C3/actions/workflows/offline.yml) show live heads; the existing workflow generates a comparison against pins. For an on-demand read-only report run `python coordination/live.py`. Do not replace pins or interrupt a current task just because a head advanced.

## External research reference (2026-12-02)
[Issue #22](https://github.com/Delliaf/ORICO_3259C3/issues/22): [iXBT review](docs/references/ixbt-2026-12-02.md) and [machine-readable leads](docs/references/ixbt-2026-12-02.json). JMS561U/0565 recovery report, clone-mode tool leads, configuration preservation, identity/TRIM and fault scenarios. External anecdotal evidence only, not a new task assignment or proof of target hardware. Read relevant sections at next normal checkpoint; existing branch scope unchanged.

## Additional enclosure research (2026-12-02)
[Issue #24](https://github.com/Delliaf/ORICO_3259C3/issues/24): [4PDA comparative report](docs/references/4pda-2026-12-02.md), [structured leads](docs/references/4pda-2026-12-02.json). Same-model positive report, dual-bay failure anecdotes, cold-start/VBUS and identity, comparative tool sources (JMS578 ROM research is NOT authorization for destructive operations). Read at relevant normal checkpoint; no task reassignment.

## Vendor-documented JMS561 failure history (2026-12-02)
[Issue #26](https://github.com/Delliaf/ORICO_3259C3/issues/26): [Hardkernel CloudShell2 guide review](docs/references/cloudshell2-jms561-2026-12-02.md), [structured reference](docs/references/cloudshell2-jms561-2026-12-02.json). P0 donor release series, SMART failure/second-port case, timer semantics and JMS56X RAID manager. Exact links extracted from guide; not verified on target. Consult at next normal checkpoint; no task reassignment.

### CloudShell2 donor intake completed
[Report](docs/references/cloudshell2-donor-intake-2026-12-02.md) / [JSON](docs/references/cloudshell2-donor-intake-2026-12-02.json), #26. Nine archives extracted, 8 unique images, 16 decoded W1 checksum/roundtrip passes. .2→.3 W2 payload identical, .3→.4 W1 identical; RAID manager unstripped ARM symbols and timer units documented. Owner-local inputs, no vendor binaries in Git. Consult at next normal checkpoint; no task reassignment.

### Owner-uploaded reference files indexed
See [ARTIFACTS.md](ARTIFACTS.md) and the [pinned resource catalog](https://github.com/Delliaf/ORICO_3259C3/tree/1c3b91a1f4e70e2ae8020f0b9eb01882ca414166/resources) for the ten already-uploaded files (5 donor archives, 4 tool archives, 1 guide). No binaries added to main. Continue existing task on existing branch; verify downloaded inputs, do not merge archive branch.

### Additional third-party resources
[Current reference index](https://github.com/Delliaf/ORICO_3259C3/blob/0fee057ac53a29c0090541420cd42c833ea8a8c0/resources/INDEX.md), [acquisition gaps](https://github.com/Delliaf/ORICO_3259C3/blob/0fee057ac53a29c0090541420cd42c833ea8a8c0/resources/MISSING.md), [checksums](https://github.com/Delliaf/ORICO_3259C3/blob/0fee057ac53a29c0090541420cd42c833ea8a8c0/resources/SHA256SUMS.txt), pinned at `0fee057ac53a29c0090541420cd42c833ea8a8c0`. 17 cataloged files, seven additional tools/collections. Consult at next normal checkpoint. No task reassignment, no active branch changes, no binary merge into main.

### Latest resource catalog
[Archive pin](https://github.com/Delliaf/ORICO_3259C3/tree/4f7968dba41f0f5d5c6bb81b4db498b7a557cb88/resources); 26 inputs organized; new JMS561U updater, MPTool releases, reader and product briefs indexed. Use existing research checkpoints, compare member hashes to avoid duplicate work. QFN64 JMS561 versus QFN76 JMS561U is a documentation lead for physical chip identification; not target identity proof. No active branch modifications.
