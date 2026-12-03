# CLASSIC — exact standalone native preservation, lab repeat evidence

2026-12-04; existing #5 / PR11. Owner in current chat states ability to read/write SPI and directs CLASSIC not to stop offline development for recovery preparation. Treat capability as owner-reported working assumption for development. It is not a recorded electrical measurement, external programmer readback or completed physical restoration drill. No assertion that G3 or EQ1/EQ2 have passed; ADR-0004 and AUDIT/export gates remain.

## Executed work

Historical parking regression was previously exercised against combined EXP02; independent AUDIT TASK-17-008 disallows importing combined-profile counts to the standalone. This session actually applies unchanged historical native fixture to exact standalone No Auto Standby only. No new firmware edits or manifest composition. Report-only offline research. Started at 5092e7b87072aa9270ac4ba0b864377769fc430a; concurrent branch advanced to 8a5a5cc97712fe3a416e1561b7b62917c587a009 with separate STANDALONE-PRESERVATION-RESULT.json and review_standalone_preservation.py. Preserve those files and current resume/handoff; this is separately named actual execution evidence, not independent engine or unique additional scenarios. Do not double-count.

Inputs: owner-provided binaries_only.zip was verified locally SHA256 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311. Direct private upload attempt failed locally with curl exit6 DNS resolution. Recovered same owner-provided archive from its pre-existing historical owner archive record at 02e86fadfa8a4565642de6768beb4f3325f31f56 through supported SFTP into dedicated mode0700 CLASSIC directory on authorized lab host, per OWNER #7392718112 and LEAD #7392777940. No sibling private scratch accessed, no new archive publication. File root-owned mode0644 inside mode0700 directory; role-level chmod failed (not permitted), then hash and directory access verified. Exact archive SHA, ZIP CRC, both 524288-byte original copies, matching raw SHA and separate matching header checked on runner. Original archive unchanged. Original and source-only historical dependencies retained in assigned private scratch.

Exact eight source pins, verified via Git blob hash before and after execution:
- W08 7805e305a3bab3e14348d3484688572f5a25137f: patches/builder.py 59f5ece201417b64e4ed181304eb1e9fff249def; patches/builder_v2.py abb340ea567dbd5ed0c45f7fca2dd67ed900d729; patches/window1_codec.py b5acec43035105cb99af4f02c80df14c85ee09f3.
- EMU 917e974a935a9f75fccd585964f6d9bc52c4983c: emulator/core/cpu.c a25aa914142c4da71fb78d648089355cdfa74a55; cpu.h 87929a58e9bbd87c2827284aa2f7998097512e91; w1_cpu.h 6531553378c6b952ba20e4a86b016140fcd49eb8.
- CLASSIC worktree detached at 46c4bbc90d59c324648a69b79e4d373b7407a654, unchanged exact test_parking_native.c e479ed0b7102beeead4b612c28d6e8fcb830150a and no-auto-standby.json 386350aab17bc977dacf5e2abd23368581cda1ca. No reset or branch changes.

In existing light runner, verified exact standalone SHA256 03dc56137b38034441e782400dd397e8341d7fa7f3ac0fe050fec2119c717d39, size524288, 38 changed bytes, configuration/outside-allowed ranges preserved, decoded W1 equal; no hardware/release flags. Only temporary original/candidate and test executable created inside automatically removed private temporary directory. Compiled unchanged fixture with GCC13.3.0 C11 O2 strict warnings. Executed both exact original/candidate comparison runs, each exit0, byte-identical result text and exact expected historical count dictionary.

| Bounded native fixture | Pairs per pass |
|---|---:|
| Debounce (2048 loss,8192 attach,6144 hold) | 16384 |
| Loss busy/boundary | 16 |
| Resume callbacks | 4096 |
| Absent-signal timer | 8192 |
| Explicit stop (64 include flush/standby preparation) | 128 |
| Total non-overlapping pairs | 28816 |

3437248 retired modeled original/candidate instructions per pass, two matching passes. See STANDALONE-PRESERVATION-LAB-RESULT.json. Reuses historical fixture/test oracle and native core; exact standalone coverage, not new independent engine or unique scenarios. No negative image modifications produced; prior combined negative controls and concurrent separate protected-span counts not claimed as new standalone tests in this report. No actual USB/ATA delivery, autonomous timer, physical parking, real reconnect-to-I/O, physical rail behavior or durability established. Bounded local preparation and callback behavior, not full original boot/transport. No modified image retained/exported, device/hardware actions or release. All formal blockers remain. Report-only input and source pins checked, no private bytes published.

Consume W01 24K, DIAG8m/n, EMU virtual power oracle, GHIDRA new lifecycle coverage and W08.41 as reported in exact role resumes; no additional cross-role implementation imported. Result fills standalone-specific bounded explicit/protective preparation evidence; not all scoped G2 or EQ3. Continue smallest remaining offline gaps without waiting for physical restore evidence; physical admission remains separate from development. Concurrent role activity observed; deliberately leave shared resume and HANDOFF to active owner reconciliation.
