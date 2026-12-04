# W01 phase10 HANDOFF

Existing draft PR #14, parent 53eff9977e89f87860ea521e4e83794fb7bf82ac. Baseline 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Read REPORT_PHASE10_RU.md. No device I/O, firmware modifications or new F IDs. W1 offsets decoded origin 0, not physical addresses.

From extracted Phase9/10 archive root, Python 3.13.5, owner-local binaries_only.zip from ORICO_MPTool_Research_Handoff.zip:
```
PYTHONPATH=phase9:phase8:phase7:phase5/completion:phase5:phase4:phase3:phase2:research/tools python phase10/event_context.py /path/binaries_only.zip phase2/audit.py phase10/out
```
Repository root: prepend research/boot/ to phase paths; replace research/tools with research/boot; script research/boot/phase10/event_context.py, audit tools/audit.py. 11/11 groups, 5884 checks (5868 synthetic + 16 structural), deterministic 3 CSVs + summary.json; tests duration differs. No full SoC/IRQ or real MMIO model. W2 comparison offset 9A00 is hypothesis only. Current graph unchanged.

Key: b0 59D3/ b1 0FB3 event handling, guard ECAB+i vs bit43, insert EC8C+6*i / D211+6*i, b0 A3:A2=7306/A189, b1=2251. FDF3 gen branch exact software effects; b0 59FC gate FDDD && FDFC && A3:A2==7306 leads 5A2A→9A62 `@m srst`; 9A62 loops four SFR96 contexts, conditional FCD8 OR A6, executes 9FD7/AA22, FC38=0 FC02=02 FC3C=60 then 9A9F self-loop. b0 7306 FDA1==0 → 9FD7, additionally context3→A939 `pwr hst off`, no physical rail proof. b1 1BBA prefix collects FCD8 for three contexts; helper 234D writes FC02/FC3C separately. No proof b1 ISR calls it. W1 FD4C..4F writes CF FF FF FF, W2 634C..4F reads for bitmap: low-byte correspondence only, not hardware alias. Preserve error/rail safety. W05 review candidates against reset incident, W06 physical verification only on approved rig, W04 NCQ/FUA/persistence still open. Next trace FC02=02 branches 93A2/1DF0 and FCD8 consumers, context restore/re-init after reset, sources FDDD/FDDC/FDFC. Independent review before integration.
