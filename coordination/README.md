# Coordination

Read [WORKSTREAMS](../WORKSTREAMS.md) first. `manifest.json` fixes the snapshot; compare live heads before resuming. `python coordination/check.py` validates the manifest and evidence-index structure offline; `--integration` also checks pinned handoff and source paths exist in an assembled checkout. Neither check proves firmware correctness or byte equality; see #17 for tree/blob audit. No device I/O, network, secrets, or new Actions workflows. Refresh via coordinator-only PR; never overwrite active research branches.
