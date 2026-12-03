# Strategic risk register

Architect-level risks are stable R-IDs, not replacements of F01–F08 or technical issue queue. LEAD reports changed state; AUDIT owns formal blockers. All below open at snapshot; not independent audit conclusions. Severity: critical = data/recovery/release; high = architecture/qualification. Mitigation must have exact artifact and explicit scope to close.

| ID | Risk | Severity | Owners / dependencies | Closure evidence |
|---|---|---|---|---|
| R-01 | Wrong owner/tag/stale command, shared state | critical | W01/CLASSIC/EMU, F02/F07/F08 | valid ingress -> physical port -> retirement, race/fault and peer isolation |
| R-02 | FLUSH/error lost before status | critical | CLASSIC/W01/W08, #4 F05/F06 | durable owner-specific latch, real completion/error, independent replay and physical G4 |
| R-03 | stale capacity/descriptor, LBA truncation | critical | W01/W08/CLASSIC, #3 F03 | coherent generation, bounds/immutable copy through dispatch, fault tests |
| R-04 | cache/WCE/FUA/NCQ mismatch | critical | W01/CLASSIC/W08, #4 | physical cache policy/readback and write/flush ordering, media oracle |
| R-05 | Always On bypasses protective stop/rail | critical | CLASSIC/DIAG/W06 | separate idle/STOP/rail/reset, polarity + safe parking/peer tests |
| R-06 | CODE reads changed executable bytes | high/critical if affected | GHIDRA/INT/W08 | reachable ranges/contexts or independently proved noninterference |
| R-07 | target ABI, stack, IRQ, DMA timing | high/critical if affected | W01/GHIDRA/EMU | context-specific clobbers, target link, independent timed/async tests |
| R-08 | ROM/bank mapping/W1-W2 incomplete | high | W01/DIAG/EMU | physical mapping or explicit proven ROM ABI, autonomous boot and inter-window |
| R-09 | recovery cannot restore board | critical | OWNER/W06/DIAG | G0/G3 independent external backup/readback+restore on isolated media |
| R-10 | common-mode evidence (Phase16 lift) | high | AUDIT/INT | graph lineage, independent engine/oracle and negative tests |
| R-11 | identity RPM unknown, provisioning mismatch | high | W01/CLASSIC/DIAG #2 | accepted fresh Word217 and mapping across mixed/empty/hotplug |
| R-12 | evidence/prompt/private binary leak or context/compute loss | high | INFRA/LEAD | guard, manifest, owner-local backups, restore drill and resource limits |

Critical release blockers remain open until applicable gates proven; no statement here authorizes tests. See CRITICAL_FACTS and current Issues for evidence, no duplicated task statuses. Risk updates use append dated amendment or ADR when strategy changes.
