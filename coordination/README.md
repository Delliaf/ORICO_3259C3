# Coordination

Read [WORKSTREAMS](../WORKSTREAMS.md) first. `manifest.json` fixes the snapshot; compare live heads before resuming. `python coordination/check.py` validates the manifest and evidence-index structure offline; `--integration` also checks pinned handoff and source paths exist in an assembled checkout. Neither check proves firmware correctness or byte equality; see #17 for tree/blob audit. The structural checker uses no network or device I/O. No new Actions workflow. Refresh via coordinator-only PR; never overwrite active research branches.

## Live discovery and integration validation
- [Live open PRs](https://github.com/Delliaf/ORICO_3259C3/pulls) and [existing CI summaries](https://github.com/Delliaf/ORICO_3259C3/actions/workflows/offline.yml) show current heads. `python coordination/live.py` generates the same report via read-only API, without altering pins. A private repo requires an authorized read token in the environment, never a committed token.
- `python -m unittest discover -s coordination -p test_live.py -v` tests the report without network.
- `python coordination/guard.py` checks tracked file paths; not a full secret scan.
- `python -m unittest coordination.test_cross -v` requires the integration checkout; compares three CRC implementations and checks the inner/outer verification boundary on synthetic images. Integration CI also runs builder, emulator, and host C build. No target link, firmware generation or hardware validation.
