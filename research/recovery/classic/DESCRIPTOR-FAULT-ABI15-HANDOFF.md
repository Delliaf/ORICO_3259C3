# W05 — descriptor failure guards and shared fatal stop (ABI15)

Issue #5 / PR #11. Parent ff3ee57355d14961a4ada6dbedd908ad81b54bb0; tested source 5112e854ed8de5f9ec42b2f8a4cb1ff4bf9db02e. Classic only. No new firmware edits.

## Inputs

W01 Phase23C 081ee6a128e5bce2f8220328209b3e02d3e0b9f6, latest handoff still same at 3bbf3f836630fee150888172e449dbf5dc8d684b; W08.14 8c980dbede547b9edfe413675d2d1d0435f0a213; emulator ABI15 9a2e11989e153f89d28786cb4c50614d361ae97a unchanged; Ghidra 0ad6e2b2654a0d7f4f6686966fc7be5131bd762d, rechecked handoff at 29d529921de68d0244d2cc29a6380dcf3ae11f33. Prior W05 IRQ/RING handoff read. Phase23C establishes local W1 service error cleanup and retained failures, not ordinary W2 transport or inter-window ATA fault linkage. No upstream full suite rerun. Disposable scratch lost; restored own /workspace/w05-fault-07 in orico-w01-phase21, no sibling changes. Archive SHA256 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311, baseline SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Twelve fetched source blobs verified. W08 base packer unchanged, actual R1 exact prior SHA256 015f006652e1de8135850acb1113c5889b7ae01477aabd80386ffa0decab7491, 44 changed bytes, config and W1 unchanged. No proprietary export.

## A — descriptor phase mismatch is a shared fatal stop, not yet incident causation

W2 actual scheduler 6A76 invokes first callback via5AE6, then optional second callback5C:5D when bit0F set. Tested original RET DF58 first callback and original3C4F or C7B7 second callback. Stop at6A99 before standby patch if returned. D503 and D95D readiness: bit00 set reads50E6==08 and 50E5.bit0; bit00 clear alternatives007B.bit0 and006B.bit7 not exercised in this checkpoint.

3C4F reads704B.bit7 into bit02, masks630C with1F, writes4B07 and computes descriptor address3FE3+8*tag. Saves pointer3FE0/1. If descriptor+4=0, checks state1 at3D27..2E; incorrect states callD6A7 with R7=20. Correct state1 proceeds through3D59 in tested bit25=1/bit00=1 fixture then 3DC0->811F, verifies state1 again, writes2, prepares5044..47 and5050=52 (bit02=0) and78E3=80, sets callback C7B7. Descriptor neighbors unchanged. No actual completion or physical transfer assumed.

C7B7 checks78E5,78E4,78E3; selected fixture routes7BB2. D503/D95D checks; descriptor+4 nonzero triggers7BE3->D6A7 code20, otherwise state !=2 triggers7C34->D6A7 code20. Correct state2 sets5051=80, copies descriptor+2/+3 into351F/3520 via835E, then reaches ordinary critical section DC55. Both normal and fatal paths reach DC55/E8, so the mere trap cannot diagnose failure. Test verifies actual stacked return PCs: fatal D6AF with parent3D31/7BE6/7C37 versus normal8369 with parent7C1B. No bypass of E8. At fatal entry3543=20 but3FD0 not yet written. Separate post-E8 local body D6AF copies3543 to3FD0, then D6B7 self-loop; 32 native instructions per variant remain at same PC. No claim watchdog or physical reset executes. Shared queue remains in fixture at trap/loop; no fabricated successful command or queue completion. This is a credible mechanism for shared service stoppage, not proof actual disk timeout produces bad descriptor. W2 IRQ0013/7391 aggregates completion bitmap4B00..03 from634C..4F and copies7096/97 to4B04/05, but 630C producer/inter-window transport still unresolved.

## B — alternative local abort candidate (static, not qualified)

9A64 uses R7 index ->3FE3+8*tag, sets3FD0=70, calls5618 and D853, clears selected descriptor state/next byte, B69A/B69E cleanup, optionally copies 8-byte follow-on descriptor from+100, sets4B07=FF and78E5=80. 5618 reads selected descriptor+2/+3 and local3488+IRAM40 status; prepares shared response buffer3522..3543. D853 maps780D bits7:5 to IRAM40 and calls CCAC local error writer. Call9C6C from9C12 checks ready,4B06 nonzero,3600 bit7 clear/tag bits4:0, state1 or2; C11F/A178 before9A64. Call9F6F from9F40 iterates all32 entries in state2, records code29 then calls9A64, later clears per-tag hardware slots. Also4500->4569->4590 alternative error path writes3FD0=70 and code29 before5618. These are potential existing mechanisms, not a proven per-SATA-port abort or safe drop-in for D6A7. Shared buffer, tag/LUN association, status delivery and concurrency must be established. Do not patch D6A7 to RET, skip phase checks, or substitute 9A64 globally. No new F ID.

## Executed qualification

Strict GCC C11, exact packed stock/R1 on ABI15; 600 ingress pairs (400 not ready,40 valid phase1,160 invalid),400 phase2 pairs (40 valid ordinary E8 boundary,360 invalid fatal E8 boundary),8 separate post-E8 spin pairs,127216 retired instructions both images. Tags0/1/7/8/31, both W2 banks, all four register banks, phases0..4 and auxiliary flag0/1, explicit readiness observations. Strict whitelist, exact CPU/SFR/XDATA and ordered bus comparisons, no injected completion. All outputs repeated identical, six CRC-valid mutants rejected (tag mask, phase1 repeated guard, phase2 aux/state guard, actual first fatal code, fatal loop). Initial negative at8137 escaped because invalid ingress triggers earlier3D2E; corrected to3D2D and asserted actual stacked callers, not weakened oracle. Valid path still tests repeated guard811F. Final qualifier exit0. Two Git blobs match tested bytes:
- test_descriptor_fault_abi15.c 8e856ed792c484fa19779b9014e13c46e2c0ecab
- qualify_descriptor_fault_abi15.py 4dfe99b1272dced43bdb83cfc978791a6946d718

```sh
python3 research/recovery/classic/qualify_descriptor_fault_abi15.py /owner-local/binaries_only.zip --builder-root /path/to/W08-8c980db --emulator-root /path/to/ABI15
```

## Next / decision

Prioritize actual 9C12/9F40 abort sequence and 5618 response construction, correlate tag/LUN producer and physical port, trace 630C/78E3/E5 ownership from ATA errors and actual transport. Need prove no false success or stale response and healthy-context progress before a narrow call-site patch. E8 remains strict. EXP02/R1/R2 unchanged; no full preflight or R2 fresh replay. No new firmware edits, hardware commands, release, merge, or physical proof. G2 incomplete/G3–G6 open.
