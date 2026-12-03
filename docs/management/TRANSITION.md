# Phased activation and automation backlog

No global pause. Each stage has owner, entry and exit, failure fallback. Existing research continues on current refs and governance until activation. This design PR is documentation only; do not merge active research branches, copy old C, rebase others, or create sandbox/workflows. Existing infra coordinator retains all previous duties until handoff.

| Stage | Owner | Acceptance / fallback |
|---|---|---|
| T0 organizational PR | ARCH + OWNER/maintainer | review/accept docs, no source changes; if deferred, old rules remain |
| T1 strategic memory | ARCH | index+ADR+handoff pinned, complete links; done as package, no claim operational activation |
| T2 LEAD first session | LEAD | read live refs/handoffs, identify leases, current task/review queue, initial resume/brief, transfer root ops ownership from old coordinator via #17; if not ready old coordinator continues |
| T3 INT and AUDIT initialization | INT/AUDIT | separate owned doc branches/issue subtasks after LEAD reserves scope; INT historical inventory delta ledger; AUDIT first F05 lineage review and formal scoped blockers; no assignment inferred until chats launched |
| T4 INFRA transition | INFRA | retain #17/PR34, hand over root ops docs, keep environment/artifact/CI ownership; publish status and limits; no permission/spend change |
| T5 first registry | INT+AUDIT | migrate small shared subset preserving v1 projections and source history; validate example, stable IDs, conflicts/lineage; if incompatible keep old registry |
| T6 source inventory | INT | inventory all historic phase sources by pin including negative outcomes, coverage gaps and private availability; incremental adoption can start for reviewed modules before full inventory |
| T7 one-module integration pilot | INT/W08/AUDIT | exact source/contract/target gate, rollback and manifest; no bulk merge; if target blocked host-only stage explicit |
| T8 role memory migration | LEAD + each role | next natural checkpoint read instruction, create resume/result record, verify restore on new session with same branch/PR, no reassignment; legacy handoff fallback |
| T9 automation | INFRA with INT/LEAD/AUDIT | schema and link checks, synthetic fixtures, no private transfer; reviewed PR changes to existing offline workflow only if needed |
| T10 ongoing | LEAD/INT/AUDIT | on manual sessions consume deltas, backlog/impact queue, bounded adoption/review; escalate ARCH only as defined |

LEAD records role activation, owned branch, accepted handoff SHA, date, old owner release and new owner acceptance in #17/task records. New roles start docs/lead-*, docs/integration-*, docs/audit-* or research integration ref after claim; no artificial empty branches now. Old coordinator acts as caretaker until explicit handover, not simultaneous editor. If a chat cannot start or environment fails, state blocked and keep current work; do not invent active agent. OWNER opens three new chats (LEAD/INT/AUDIT), reuse INFRA, six technical chats and ARCH. No new cost or hardware permission granted. 

Deterministic automation requirements (not implemented in this PR):
- INFRA A1: reuse coordination/live.py read-only heads/PR delta; compare consumed commit vs live via ancestry; detect stale dependency, missing handoff/claim/path conflict; generate current brief inputs, not semantic summary. LEAD owns prioritization.
- INT/INFRA A2: validate schemas.json with actual JSON Schema Draft 2020-12 + semantic checks (unique IDs/revision, pins/paths/blobs, stable refs, address ranges, alias groups, dependency DAG, conflict and review links), v1 projections and annotation/index generation. Negative fixtures for wrong hash, dangling ID, invalid space, duplicate mirror, cyclic derivation.
- INFRA A3: task/result/review schema and state transitions, append-only revision checks, queue from issue pointers, role leases and memory existence; no write-token or automatic task/merge. Test missing inputs and nonancestor history.
- INT/INFRA A4: coverage union/denominator snapshot and reverse dependency invalidation, exact manifests; AUDIT checks algorithm, no inferred physical semantic or auto qualification.
- W08/INFRA A5: allowed source-only pinned SDCC/uCsim/compiler bundle tests, verify build artifacts and toolchain hashes; owner-local original packing separate. Reuse existing CI/integration gates, minimal job scope, no new schedule without consent. CI success explicitly scopes NOT RUN. No raw image/lift/listing/capture or sensitive data. ATL only by INFRA with objective need, budget consent, isolated worktrees. 
- INFRA A6: deterministic integrity/readback, link check, memory recovery drill, reviewed integration manifest check and guard; no automation decides release, writes risky refs, or flashes. Owners and AUDIT verify negative controls and privacy before automation rollout.

Cadence is event-based/manual: each bounded checkpoint produces result+handoff; LEAD runs on owner request or meaningful delta; INT/AUDIT consume queued evidence when invoked. No assumption of continuous monitoring. ARCH returns only strategic decisions. Remaining reserved decisions: owner review/merge of organizational PR, actual session launch and acceptance, expenditures, hardware and release. No other design clarification required.
