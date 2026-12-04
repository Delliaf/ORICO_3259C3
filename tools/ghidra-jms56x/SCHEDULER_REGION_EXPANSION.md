# GHIDRA — normal startup, discovery, IDENTIFY and scheduler coverage

Existing PR21/#20, parent 69c49b165c27cd6efb736fe0b6630ffdc9807caf. Owner requests actual new region coverage and no final response after environment checks alone. W01 exact checkpoint e7840dada2e868280cd4f378c91e51970565ecc8 (24A-C,24I-J,23J3z evidence); EMU 6f9a5e9bcb68e6d7342e1831bbba532b7306b62f (normal boot/virtual media handoff). Existing role runner and private original artifacts; no system changes.

## Actual structural expansion

Forty documented normal lifecycle entries considered. Four already covered by previous exports/reviews; 34 previously uncovered classified entries satisfy the existing ordinary-return structural acceptance rules. Two IDENTIFY-related entries not classified in the existing plan remain deferred; no new classification or forced flows. No computed-target inference, fault fixture expansion, or changed firmware. Exact historical conditional, command, and power review hashes checked. Selected groups: startup9 new/2 prior; discovery16 new; IDENTIFY8 new/2 prior/2 deferred; next admission1 new.

Actual Ghidra12.2 PUBLIC headless fresh project: 34/34 C outputs, zero failed, 116144 C bytes. 1315 memberships,1273 distinct instructions,1268 additional distinct instructions over the preceding full review union. Original CODE unchanged; raw P-code and edges byte-identical to prior full W2 export (29363 instruction starts,343054 P-code operations,32317 edges). Existing ordinary bodies unchanged. No repeated C exports for the 4 prior-covered roots. Exit0. New wrapper synthetic tests NOT RUN; actual original export and exact prior hashes verified. Not an independent runtime replay or semantic equivalence, physical ownership, transport, successful admission or disk durability proof. W01's bounded reference and EMU's separate virtual media observations retain their original scope; no gate closure.

Global 1254 ordinary C regions,30813 ordinary unique; 14 conditional regions,33225 ordinary+conditional unique; 5 partial regions,33325 total structural coverage of54544 classified starts. These figures are distinct instruction coverage, not percent of fully recovered firmware.

## Reproduction / retained output

    python3 -B scheduler_region_expansion.py PRIVATE_SCRATCH PRIOR_CONDITIONAL/w2.json PRIOR_COMMAND_REVIEW PRIOR_POWER_REVIEW --out NEW_PRIVATE_OUT

Existing isolated Ghidra ClassifiedDecompile.java export contract as in COMMAND_REGION_EXPANSION.md, using NEW_PRIVATE_OUT/plan.tsv and exact plan SHA. Original-derived plans/C/reports retained in assigned private scratch scheduler-regions.wvi1lc/result. Only source and aggregate published. No CI, hardware operations, modification or release. Next select additional documented ordinary firmware coverage, preserve explicit boundaries where evidence is incomplete, and defer optional tooling work. Formal blockers unchanged.
