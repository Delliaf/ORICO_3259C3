# Parallel workflow and handoff

GitHub Issues are task reservations and discussion; versioned files hold canonical evidence. A task issue includes baseline SHA, scope, paths, acceptance and dependencies. Claim by comment before work; update with branch and PR; release reservation with handoff. Coordinator resolves competing edits to global indexes and assigns finding IDs.

Example:
```sh
git fetch origin
git worktree add ../orico-W04 -b research/W04-write origin/main
```
Each worktree uses its own ignored local input and results. Do not put original images in worktree commits. One PR per coherent finding or experiment. Commit convention: `research(W04): trace FLUSH completion [F05]`, `test(F01): cover mixed ports`, `docs(W06): record recovery evidence`. PR body references issue (not automatic closing until criteria met).

Handoff per task: copy docs/templates/HANDOFF.md to research/<stream>/handoffs/<date>-<slug>.md; include last verified commit, entry points, evidence, unknowns, tests and next precise step. Findings can be revised with dated amendment; use links not duplicate conflicting facts. A later agent must independently verify critical conclusions. No unsupervised hardware commands.

Release integration: use separate integration branch; review overlapping byte ranges, expected old bytes, firmware hash, all bank CRC, preserved config, rollback procedure and test results. No merge or tag claiming release readiness before approval.

## Synchronization amendment — 2026-12-02
The coordinator's [WORKSTREAMS](../WORKSTREAMS.md) and [manifest](../coordination/manifest.json) are a dated index, not a live task scheduler. At each checkpoint fetch current main and inspect dependency PR heads; record pinned SHA and local input hash/availability. Do not rewrite others' history or change their base while they work. Update only owned paths; notify the affected issue with evidence and limitations. Shared indexes are proposals of software evidence, not a hardware contract. Integration snapshots use pinned trees, reject overlapping paths/deletions unless explicitly reviewed, retain source provenance and run offline checks. Never merge an integration snapshot into main as a release. For missing local inputs use [ARTIFACTS](../ARTIFACTS.md), not public upload. See [ADR-0002](decisions/ADR-0002.md).

## Live index and integration CI
The native open PR list is always current; existing offline CI writes an automatic read-only live-head comparison to its job summary. `python coordination/live.py` can also query the API with normal read access (GH_TOKEN or GITHUB_TOKEN if private). No scheduled jobs, new runner class, or write-capable workflow token. The pinned manifest is deliberately not auto-edited. Expanded synthetic CRC, builder, emulator and host-compile checks run only on integration/* branches. Real-image differential tests require owner-local inputs and remain separate. Existing research branches need not change or rebase just to receive this update.
