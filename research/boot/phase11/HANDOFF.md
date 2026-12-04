# W01 phase11 handoff

PR #14 parent ec548295a9d8a8ba0a85c841365e4dc20554d487. Baseline SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Read REPORT_PHASE11_RU.md and consolidated/INDEX.md. Owner-local archive root:

```sh
PYTHONPATH=phase10:phase9:phase8:phase7:phase5/completion:phase5:phase4:phase3:phase2:research/tools python phase11/reset_context.py /path/binaries_only.zip phase2/audit.py /new/output
```
Repo: prepend research/boot/ to phase paths; replace research/tools with research/boot; use tools/audit.py and script research/boot/phase11/reset_context.py. The phase11 script uses archive-local dependencies; compact GitHub codec lacks CLI but core API is sufficient for phase2+ analysis. 9/9 groups, 134818 checks. Four generated files exact on repeat. No firmware/device changes, no merge. FC02=02 initialization b0 93A2/b1 1DF0, FC02=FF at 6239/2727. FCD8 mask gate b0 A189 and clear 9CBF, full tail b1 1BE8..1C12; FCD8 also written 4D as part of FCD7/FCD8 pair in b1 0369. No evidence of actual rail or reset retention. Next: E7C9/AD3A and A189/8FB7/985B/9CB1, A6 indexed semantics, missing W1 b0 callback roots and NVRAM provenance. Coordinate W04/W05/W06. Keep physical validation and release gates separate.
