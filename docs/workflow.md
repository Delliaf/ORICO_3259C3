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
