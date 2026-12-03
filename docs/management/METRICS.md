# Objective coverage and qualification metrics

INT creates immutable coverage snapshot with baseline, catalog version, exact source pins, view equivalence groups, interval unions, unknown ranges, counts and method. Never compare snapshots with changed denominator without delta explanation. Coverage counts original unique logical bytes separately from physical raw flash copies; show both if relevant. W1 distinct bank-specific code separate; W2 mirrors dedup only if exact verified equivalence. Shared tails and internal entries counted once for byte union; function body and entry counts separate, multi-context coverage per entry/contract. Unknown/orphan candidates distinct from proven executable. Don't add test counts or call duplicate evidence independent.

| Metric | Numerator / denominator |
|---|---|
| Accounted original bytes | union represented bytes / exact declared baseline region bytes; separate whole SPI vs payload and each W1/W2 view |
| Classified bytes/instructions | union classified instruction bytes (data/orphan separate) / catalog scope bytes; count distinct instruction starts / versioned candidate catalog starts, unknown bytes reported |
| Discovered entries | distinct EP IDs with evidence / versioned candidate entry inventory; true total unknown until complete, do not claim global percentage |
| Studied bodies/entries | evidence-backed partial contracts / unique catalog bodies/entries; explicitly partial vs fully bounded |
| Decompiled | reproducibly exported bodies / eligible catalog bodies, failures and unsupported separately |
| Semantic reconstructed | accepted original-behavior contracts / required entry-context contracts; byte union, subsystem and criticality alongside |
| Independent C/ASM | independently authored accepted modules covering contracts / required contract set; machine lifts excluded |
| Target compiled | unique selected modules with actual pinned target compile / planned selected modules; host GCC excluded |
| Target linked | modules with actual target link/map / planned selected modules; overlaps/ABI errors excluded |
| Target code verified | qualified changed code spans and contracts / all modified/selected spans/contracts; target differential, CODE/ABI checks explicit |
| Integrated | accepted modules in pinned snapshot / required selected modules, plus covered unique ranges; not same as release |
| Hardware subsystems | physically qualified subsystem/operation-context tests / approved required matrix; physical sample != qualified behavior |
| Critical dependencies | count open/blocked/stale R/F/claim/ABI/gate refs and per-profile affected coverage; no denominator invented |

Each metric reports exact numerator, denominator or unknown, unit, profile/window/context, version, method, source/qualification pins, excluded/unknown, previous snapshot delta. Complexity: by subsystem count and unique byte union, critical path owner/FLUSH/IRQ/etc separately; no weighted composite unless ADR defines reproducible weights (none now). Original Reference scope lossless and annotation; Classic exact manifest and applicable risk/G0–G6 matrix; Hybrid same plus module coverage and target compile/link/ABI; Native independent required subsystem matrix and all required contracts, boot/link/ROM/physical path. Gates report pass/partial/blocked/not_run with evidence, not percentages averaged. Report historic numbers as historical, not current dashboard. AUDIT checks catalog drift/duplicate inflation and data/code alias accounting; INFRA computes interval union and graph impact after INT validates inputs. No new tests executed for this architecture.
