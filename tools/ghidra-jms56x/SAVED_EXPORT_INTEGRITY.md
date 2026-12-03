# Saved export integrity after GHIDRA role transfer

Parent e5a9a2c292a9600736dbceeb3b737fc18b5f70b2. The persistent lab checkout was clean, detached at ancestor 89c5fb6; fetched current remote refs and advanced to the published GHIDRA head without resetting or changing another worktree. Existing private project directories retained. No full Ghidra export repeated.

New read-only verifier checks six historically pinned files per logical view, CODE identity from the pinned plan, exact P-code instruction inventory, function membership, refusal reason totals and disjointness, C file inventory and UTF-16 lengths. Outputs aggregate counts/digests only. Actual original-plan on the authorized GHIDRA server: 18/18 pinned file hashes, 3/3 CODE identities, 54544 instruction rows, 1190 C files, 32 refused candidates (8/4/20), 28524 distinct instruction memberships within ordinary regions; 26020 outside ordinary regions. Outside does not mean unused or unreachable. Two checks of all three views matched; the second explicitly checked the first new C inventory digest. New digest algorithm v1 is a future baseline, NOT a comparison to the historical C tree hash. Refusal keys are checked for duplicates/overlap and counts/reasons, not independently authenticated against a historical refusal-file digest. No Ghidra database reopen, new semantic recovery, original replay, hardware or target/release qualification in this checkpoint.

Python 3.12.3, actual persistent lab, source-only synthetic 11/11 unit tests including ten negative controls; no private CI inputs.

    python3 -B -m unittest -v test_verify_saved_exports
    python3 -B verify_saved_exports.py PRIVATE_PLAN_ROOT > saved-export-integrity-results.json
    python3 -B verify_saved_exports.py PRIVATE_PLAN_ROOT --compare saved-export-integrity-results.json

Keep all original artifacts local. Aggregate result is saved-export-integrity-results.json. Historical pins come from original-decompile-results.json. The 13 conditional regions and six uncovered W1 callers are still pending; neither the ordinary refusal partition nor these integrity checks constitute qualification of them. All four formal AUDIT blockers unchanged.
