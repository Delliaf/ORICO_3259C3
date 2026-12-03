# Initial operational brief — 2026-12-03

Owner: LEAD after activation; initial architect snapshot. Not a synchronized integration, audit or release. Main af824d57fcc004bfb7fdcfd5e55e2f842b1e840e. Live heads sampled; latest handoffs read, not rerun. Future LEAD update: date/base, changed heads with checkpoint/handoff, changes in critical risks, blocking reviews, resource issues, decisions requested, next priorities. No duplicate root STATUS; link it.

| Role | Head at observation | Checkpoint / next from handoff |
|---|---|---|
| W01 | b31533924ecf30c170d34e68a3d2a052cfb2226a | J3q: reset-prefix to identity; RPM provenance, strict replay, paired response and IRQ |
| DIAG | same W01 branch | 7g capability registry, offline regression, safe owner/timing evidence |
| GHIDRA | cf50962791ce9fdfdd34d95f9c313e7e448655cb | copy/IRQ boundary; caller bank/EA, independent engines |
| EMU | eec7d49b826edfde82a28fc74746086a1a42a2b0 | continuous translated-C loop; native mode6 staged NOT RUN, actual event ownership |
| CLASSIC | c6d478497a0c90f6bf6b7fa387cd38e5f097da04 | F05 local status staging; durable owner/error latch, independent review |
| W08 | 469e5a9f6fd52543cf04aaca67ea2619e2d37d5d | 29 exact packed C overlay confirms F05 local counterexample; coherence/target gates |
| INFRA | c9e51707feb3fda8a90540d24a427cd4b8121cf6 (PR34) | ATL reported stopped in EMU handoff; actual runtime not independently inspected |

Handoffs paths in ../management/roles.json; use live refs on next task. Highest cross-stream dependencies R-01/02/03/07, F05 plus RPM, CODE-as-data, independent replay. G0 offline only, G3–G6 not completed; no authorized release. #17 pending W08-specific CI review as reported; existing CI green ≠ full qualification. No current new hardware approval. No new work assignment; LEAD must reconcile latest heads before scheduling. Strategic escalation now: none beyond governance acceptance; unresolved technical details remain with roles.
