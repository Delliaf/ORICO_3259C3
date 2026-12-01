# W01 phase9 HANDOFF

Existing draft PR #14, parent bf67339b3832f2e697e9e32bafb0908eb5c830b0. Baseline 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Read REPORT_PHASE9_RU.md. No live hardware, flash changes, new F IDs or release claims.

From extracted archive root (Python 3.13.5):
```
PYTHONPATH=phase8:phase7:phase5/completion:phase5:phase4:phase3:phase2:research/tools python phase9/queue_boundary.py /path/binaries_only.zip phase2/audit.py phase9/out
```
Repo: prepend `research/boot/` to phase paths; replace `research/tools` with `research/boot`; script research/boot/phase9/queue_boundary.py, audit tools/audit.py. 9/9 groups, 51330 synthetic cases; regenerate 4 CSVs and summary.json. Tests not physical; explicit indexed aperture hypothesis only. vm_ext adds XRL A,Rn to phase8 VM, no prior file modification.

Key W2: 8A2E (tag-only) / A6DA (tag+LUN), 7806 selects index; 7905/06 tag, 7908 LUN match only A6DA. 3C4F uses 630C&31 to pick same 3FE3+8*i slots as 6DBB allocation from 7808&31, promotes shadow, requires state1, B311 Ready IU / AEEE tag staging, 811F state2. 9D09 copies 5340 to 791F and 5341..535F to 7900..791E. IRQ7391 gated OR of 634C..F→4B00..3, snapshot 7096/97→4B04/05; all 4 literal DPTR refs are reads, unknown hardware producer. B9AA branches on 4B04 bit0 to 77BC or D2C5. 6FE1 tests 7094=34/5F, B48B waits 34/A1, no proof SDB generates bitmap. D349→DD9A→B8D0 reproduces known FLUSH staging and status/timeout gates, not persistence. 12 raw IRAM23 byte-wide candidates all unaligned, no conclusion FUA ignored. Next inspect 8D06/8D0B dispatch and raw command buffer, W1 event dispatch 59D3/0FB3, 630C producer/NCQ tag ownership, CBAD/DF5D and D883/DE37/BE70 host completion with W04/W05. Preserve error/rail safety. Do not equate synthetic execution with hardware.
