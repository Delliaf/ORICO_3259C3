# W01 phase4 HANDOFF

Existing PR #14 / research/W01-mptool-deep; parent 5e6625fd76f966a8b8cd7d6b07c783d0d640c5dc. Baseline SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Read REPORT_PHASE4_RU.md, semantic_map.csv, selected_pseudo.c, out/register_dictionary.csv, out/summary.json. Offline research only. No firmware changes or device I/O; no new F IDs. No public release.

Reproduce from full archive root, Python 3.13.5, with owner-local original inputs (unpack JMS56x-main.zip and Jms561-fw-update.zip to local directories, do not execute vendor binaries):

```
PYTHONPATH=phase2:phase3:research/tools python phase4/register_compare.py phase2/audit.py /path/binaries_only.zip /path/FwUpdateTool_v1_19_17_6.zip /path/JMMassProd2_v1_16_14_1.exe /path/JMS56x-main/firmware /path/jms561b_v8.1.3.6.bin phase4/out
PYTHONPATH=phase2:phase3:research/tools python phase4/fragment_checks.py /path/binaries_only.zip phase4/out
```

In GitHub checkout use PYTHONPATH=research/boot/phase2:research/boot/phase3:research/boot; tools/audit.py; research/boot/phase4 scripts. Output to local directory, not production paths. Check every input/code SHA in summary.json; results depend on exact archive versions. Expected: 31 blocks, 66510 raw sites, 11220 candidate aligned patterns, 590 cross-key matches, 452 distinct cross-key addresses; 1607 dictionary addresses, 7046 union candidate sites; 9 tests pass, 131456 bounded original-byte executions. Full local tables generated from originals; only aggregate dictionary/summary + curated evidence in Git. These are not dynamically executed coverage or a full MMIO register specification.

Key new evidence: W2 u3_enter_iddq_all CC4F / exit D0D9 (7280 bit5 and 7072 bits0:1); 13 JMS578 code variants same two masks; 567 origin candidate, coherent 7072/7280 sequence. W1 GPIO test links FB03/08 to FA06/13 and FAA6/FAB3; FBFF g-mux bonding label; FB09 differs between banks, no physical pad proof. W1 LED 921A uses EBC6+SFR96, EC86/ECA4 lookup and writes FA00+pad. W1 vs W2 observed XDATA ranges disjoint, not proof of two cores. FC02 FF/02 and FC3C/FC3D writes shared with 561. Do NOT equate USB IDDQ, GPIO or host/device modes with HDD power. No register patch.

Next: W05 trace D626/BECE and D2DB/D53F to completion/rail boundary; W01 prove dynamic FB/FA address selection and NVRAM provenance; W06 isolated PCB/rail evidence when owner approves. Extend donor CFGs and compare function-level CE702 deltas. Mask ROM, full runtime map and full C reconstruction remain open. No new F IDs. Preserve original CRC/config and no production flashing before independent review and release gates.
