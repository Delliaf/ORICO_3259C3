# AGENTS.md — ORICO firmware research

## Mission and safety boundary
Data integrity is the first priority, not throughput. Scope: owner-authorized ORICO 3259C3, project 0565, 105.1.0.7, baseline hash in firmware/baseline.json. Work offline by default. Never claim a build safe merely because it boots, CRC matches, or synthetic tests pass. No changes to the live enclosure, production HDDs, partitions, power, Windows drivers or firmware flashing unless the owner explicitly approves the particular operation. No destructive tests outside isolated sacrificial media. Never suppress ATA errors or return GOOD for failed operations. No automated flashing in CI.

## Start every task
1. Read README, STATUS, ROADMAP, docs/findings/INDEX, docs/architecture and docs/workflow. Read relevant original audit sections and linked issue.
2. Check current main and existing branches/PRs/issues. Claim a bounded task in its GitHub issue; record scope, files, baseline SHA and dependencies. If another agent owns it, coordinate or pick a different task.
3. Create branch research/<ID>-<slug>, fix/<ID>-<slug>, or docs/<ID>-<slug>. Use separate git worktrees; do not share mutable generated files. Do not force-push or rewrite main.
4. Work on one subsystem or finding per change; use stable IDs from registry. New ID allocation is coordinated through issue and index. No speculative multi-subsystem patches.
5. Record evidence with CPU/Flash address, exact bytes, code path, source and baseline hash. Separate observations, interpretations, hypotheses and external comparison. A signature is not proof of executed behavior. For corrections, append a dated amendment; do not erase history.
6. Reproduce relevant tests; record command, tool version, inputs/hashes, expected/actual, exit status, limitations. If unavailable, say NOT RUN and why. Never claim hardware test results from simulated RAM.
7. Update finding file or subsystem note, per-task handoff, CHANGELOG (or task-local entry for coordinator to merge), and STATUS/registry through coordinator. Open a PR linking the issue. Describe risk, affected byte ranges, validation, rollback, outstanding questions. Do not merge a firmware change without independent review and explicit release approval.

## Evidence and IDs
- F01–F08 are immutable audit finding IDs; new finding IDs F09+ coordinated centrally.
- W01–W08 are workstreams, Txx hardware tests from audit; ADR-xxxx decisions; EXP-YYYYMMDD-<slug> experiments.
- Evidence: A = exact bytes or reproducible local test (state what was actually tested), B = strong interpretation but unresolved hardware semantics, C = hypothesis/unknown. Hardware confirmation is a separate field. Do not silently upgrade status.
- CPU addresses hex 0xNNNN, flash offsets 0xNNNNN, bank 0 offset +0x10000 and bank 1 +0x30000 for Window 2 only. Always state address space (CPU/IRAM/XRAM/MMIO/Flash), bank and version.
- Treat original dump read-only; verify SHA-256, never overwrite. Store binaries, private serials, full SMART/Windows logs, credentials and generated images outside Git. Sanitise evidence, preserve useful LBA/status/timestamp without serials or personal paths. Do not upload proprietary images to a public service. Third-party sources require attribution, license review and pinned revision when actually imported.

## Parallel ownership
Each agent owns its workstream directory, issue and distinct branch. Coordinator owns root STATUS, ROADMAP, CHANGELOG, global indexes and shared symbol names. Submit proposed symbol changes in your local notes until merged. Before integration, rebase or merge updated main non-destructively, resolve semantic conflicts, and repeat affected tests. Do not interpret task reservation as a running background agent.

## Definition of done
Evidence indexed and reproducible; original data and code preserved; tests pass or blockers explicit; no unreviewed deployment; PR includes exact base SHA, changed paths, links to findings, risks, next step and handoff. Release gates in docs/validation.md apply even when user requests maximum speed. No untested patch may be labeled production-ready.

## Cross-stream synchronization (2026-12-02; #17)
Before each bounded checkpoint read the current main [WORKSTREAMS.md](WORKSTREAMS.md), live relevant PR heads and issue handoffs, even when your worktree has an older AGENTS.md. Record exact consumed commits, changed dependencies, and local input availability. Existing branch ownership and paths do not change; do not rebase or reset another agent's branch. Only the coordinator writes root coordination files and shared evidence indexes; propose changes via #17. Checkpoint source, tests, limitations and a resumable next step after each bounded task; notify affected issues with exact commit links. If a dependency advances mid-task, finish the pinned experiment or explicitly restart against the newer pin. Unknown MMIO/ROM remains unknown. Integration snapshots are research-only and are not release approval. Do not post private conversation transcripts or owner prompts. Never commit owner-local archives or original/decoded proprietary images.

## Resume without interruption (#17)
At the next normal task checkpoint, read the current default-branch AGENTS.md and WORKSTREAMS.md through GitHub (not just the older checkout). Continue the exact existing task and branch; no new claim, reset, forced rebase, or task switch is required solely for this update. The pinned manifest is for reproducibility; the live PR listing and existing CI job summaries expose newer heads. Consume newer evidence only after reading its handoff. Do not copy raw user instructions or private artifacts into GitHub.

## Existing third-party reference intake (#26)
At the next normal checkpoint consult [ARTIFACTS.md](ARTIFACTS.md) for the owner's separately archived donor/tool files. Do not merge the resource branch, commit binaries in development branches, mirror vendor material, or weaken CI protections. Pin the resource commit and verify SHA-256 before offline inspection. No private originals, diagnostics or prompts may be uploaded. No change to active tasks or hardware approval.

### Latest archive pin (#26)
See latest section of ARTIFACTS.md for updated archive index; the owner explicitly retained one already-uploaded backup in the separate archive branch. Do not copy it to other branches, public CI, issues or external mirrors. No general exception to private-input rules. Current archive branch must never be merged into development.

## Current checkpoint index (2026-12-03; #17)
Use current main WORKSTREAMS.md and coordination/current.json to locate active streams and reviewed heads. coordination/manifest.json is the historical integration pin; do not silently substitute new heads or change shared evidence pins. Read hardware/BOARD-20261203.md for owner-reported physical JMS561U and unresolved board wiring. Historical PR9/12/13 evidence is now in main; issues #1/#2/#4 remain open. No changes to task scope, active branches, hardware approval or release gates.

## Governance v1.0 — ADR-0003
After acceptance of the organizational PR into main, read [architect index](docs/architect/README.md), [Governance](docs/architect/GOVERNANCE.md), [roles](docs/management/roles.json), your permanent [role instruction](docs/management/ROLES.md), [Memory](docs/management/MEMORY.md) and [Process](docs/management/PROCESS.md) at the next normal checkpoint. The new ownership matrix supersedes earlier single-coordinator ownership clauses only after explicit handoff of the respective responsibility in #17; until then the existing coordinator remains caretaker. Keep all current working refs, PRs, tasks, findings, historical handoffs and safety requirements. Do not start a new branch or change your task merely to adopt the rules. LEAD owns task revisions/root status; INT owns shared knowledge and canonical research source after handoff; AUDIT independent reviews/blockers; INFRA owns CI/ATL lifecycle and artifact/compute administration. Architect handles strategic decisions, owner retains goals, costs, physical operations and release. No automatic chat launch or background delivery. Use existing legacy handoff until compact resume published. Research knowledge/source acceptance is separate from target/image qualification and deployment; no weakening of existing firmware merge approval or G0–G6. Existing ADR-0001/0002, private-input restrictions and prior technical evidence remain. Compute: permitted GitHub Actions first, local ChatGPT for private/small work, ATL only objective need and controlled by INFRA. No new workflows/heavy runs without coordinated need, no unauthorized spending. No changes to production hardware. See [Transition](docs/management/TRANSITION.md).
