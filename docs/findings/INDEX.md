# Findings registry

IDs are stable; status reflects scope of evidence, not release readiness. A = observed bytes/local test, B = interpretation, C = unknown. All hardware validation pending.

| ID | Title | Evidence | Workstream |
|---|---|---|---|
| [F01](F01.md) | TRIM-based SSD misclassification | A local test | W02 |
| [F02](F02.md) | LUN/port indexing mismatch | A/B | W02/W03 |
| [F03](F03.md) | UNMAP upper LBA truncation | A local test | W03 |
| [F04](F04.md) | Write cache enable path | A/B | W04 |
| [F05](F05.md) | FLUSH path and host completion | A/B, incomplete | W04 |
| [F06](F06.md) | WRITE/NCQ/FUA ordering | C | W04 |
| [F07](F07.md) | Disconnect/reset behavior | C | W05 |
| [F08](F08.md) | Dual-disk error isolation | C | W05 |

Source: [audit 0.1](../audit/REPORT_RU.md). New IDs allocated by coordinator. Record evidence, scope, limitations, tests, mitigation and status in individual file; keep prior conclusions in amendment history.
