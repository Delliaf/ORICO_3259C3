# Reproduce the complete local archive

Python 3.13.5; standard library; analysis only. Preserve old outputs. Unpack the original `ORICO_MPTool_Research_Handoff.zip` into a separate INPUTS directory (only `input/binaries_only.zip` needed for code analysis). Extract the firmware directory from `JMS56x-main.zip` and `jms561-fw-update/` from `Jms561-fw-update.zip` into INPUTS. Copy `FwUpdateTool_v1_19_17_6.zip` and `JMMassProd2_v1_16_14_1.exe` into INPUTS. Never execute vendor EXE. Check hashes in `INPUTS_SHA256.txt`. Do not send owner-only input to GitHub. Paths expected by runner:

```
INPUTS/input/binaries_only.zip
INPUTS/FwUpdateTool_v1_19_17_6.zip
INPUTS/JMMassProd2_v1_16_14_1.exe
INPUTS/JMS56x-main/firmware/
INPUTS/jms561-fw-update/jms561b_v8.1.3.6.bin
```

From extracted unified archive root:

```
python consolidated/reproduce_all.py /path/INPUTS /path/NEW_OUTPUT
python consolidated/verify_history.py /path/original_archives /path/NEW_AUDIT_OUTPUT
```

The first command reruns historical analysis/tests and phase11 if present; writes logs, run exit codes and comparison CSV to a fresh directory. Timing differences expected, normalize LF only for comparison, never modify archived bytes. This does not replay every historical ARM/x86 disassembly experiment or hardware operation. See phase-specific HANDOFF for exact commands. The second command opens the eleven original historical ZIP files, checks all contained SHA manifests and verifies every archive is a byte-for-byte superset of the preceding one. Manifest paths are relative to the manifest's directory. The supplied unified archive preserves all historical files, not nested duplicates of each ZIP. To verify current unified archive after extraction, run `sha256sum -c SHA256SUMS_UNIFIED.txt` (Linux) or equivalent SHA-256 checker. `local_only` contains decoded proprietary bytes; do not commit. The repo version uses root `research/boot/` and `tools/audit.py` as described in each phase HANDOFF; this bulk runner is intentionally for the local archive layout.
