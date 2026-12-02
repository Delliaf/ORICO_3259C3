# W01 Phase18 handoff

Read REPORT_PHASE18_RU.md. Existing PR #14; parent 19dd2127c3690e1190c6ceb2d91250a35987278f. Baseline 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Owner-local full Phase17 archive and matching original backups needed for static audit. Native tests require the pinned emulator source e475c8a548822ed3b305c54444af6ffa63441d92 and Ghidra strict profile from PR21 2d52a8a358b285b3ab11bc1b98b138f23e17a5ec, not extension modifications. From extracted archive root (or stage Phase18 source in ATL private workdir):

```sh
python3 phase18/pointer_audit.py . /owner-local/binaries_only.zip /new/out
python3 phase18/extract_helper.py /owner-local/binaries_only.zip /owner-local/helper_LOCAL.bin
PYTHONPATH=/path/to/pinned/emulator-parent python3 phase18/verify_pointer_native.py /owner-local/helper_LOCAL.bin /new/out/pointer_native.json
python3 phase18/verify_pointer_ghidra.py /owner-local/helper_LOCAL.bin /path/to/analyzeHeadless /new/out/pointer_ghidra.json
python3 phase18/verify_pointer_c.py /new/out/pointer_c.json
```

Build pinned emulator in its own worktree with its documented build.py first. SDCC, sdas8051 as needed, uCsim, GCC and Java/Ghidra already available in ATL. Probe scripts only create temporary executable test fixtures, never output firmware. Excerpt deliberately not in Git or archive. Raw original remains separate. Next: prove IRAM39 and active register-bank alias/IRQ bounds, original ABI thunk, 38 indirect JMP / 62 MOVC source inventory and real ROM map. Maintain strict unknown page behavior; no assumed A0/96, no hardware operations, merge, or release approval. No changes to root coordination or extension files.
