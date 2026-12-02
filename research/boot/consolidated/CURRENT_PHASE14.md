# W01 — актуальный итог после фазы 14

Supersedes phase13 readiness summary only; preserves historical reports. Machine reconstruction and byte-identical assembly are phase13 achievements. Phase14 adds complete host C-lift of 25,181 classified instructions plus 19 independently authored C entry projections and a conditional dynamic XDATA address catalogue. See [Phase14 report](../phase14/REPORT_PHASE14_RU.md), [handoff](../phase14/HANDOFF.md). The full owner-local archive contains phase14 generated C, bitmaps and inventory; these are not committed to Git. `phase14/reproduce.py` generates them from verified local inputs. Earlier phase13 and consolidated indexes remain valid historical references.

| Criterion | Current status |
|---|---|
| W1 original byte-exact reconstruction | DONE, phase13 |
| Host C lift of all classified instructions | DONE; 25,181 compiled, selected tests only |
| Independent C function projections | 19 entry points; not full C source reconstruction |
| MOVX logical address inventory | 3139 prior local constants + 224 conditional singleton + 515 bounded + 440 unresolved |
| Physical register meaning/ROM mapping | OPEN |
| Target 8051 build and hardware backend | NOT READY |
| Production firmware / Always On proof | NOT READY |

No release approval, no hardware operations, no firmware modifications. Use W05/W06/W04/W08 gates, preserve errors and hardware protections. Do not equate host C execution with target firmware.
