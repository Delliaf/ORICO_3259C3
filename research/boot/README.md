# W01 — SPI banks, CRC, boot and mask ROM

Scope defined in ROADMAP.md. Before work, claim a GitHub issue and branch from current main. Store local hypotheses, evidence, experiments and handoffs in this directory; link canonical finding IDs. Current baseline: audit 0.1. No hardware validation yet.

## Current research index — phases 1–11

See [consolidated/INDEX.md](consolidated/INDEX.md), [integrity audit](consolidated/INTEGRITY_RU.md), [evidence and amendments](consolidated/EVIDENCE_RU.md), [open questions](consolidated/OPEN_QUESTIONS.md), and [phase11 handoff](phase11/HANDOFF.md). Phase 1 repository note: [codec recovery](2026-12-01-mptool-deep.md). The consolidated index and bulk runner use the complete owner-local archive layout; local-only links/data are not in Git. No firmware or hardware changes; draft research only.

## Current amendment — phase 12

See [consolidated/CURRENT_PHASE12.md](consolidated/CURRENT_PHASE12.md) and [phase12 report](phase12/REPORT_PHASE12_RU.md). W1 candidate graph fixed point reached for paired assignments and explicit list registrations (94.73% b0, 80.92% b1). Remaining orphan/data ranges explicitly classified; no claim of complete firmware recovery. Eight additional test groups passed. Prior historical index retained. No hardware operations or firmware modifications.

## Phase 13 — Window 1 machine-level closure

See [current phase13](consolidated/CURRENT_PHASE13.md), [report](phase13/REPORT_PHASE13_RU.md) and [handoff](phase13/HANDOFF.md). Complete original-only assembly and lossless IR regenerate locally; 25181 instruction encodings and full image equality verified. This is not a standalone replacement or hardware validation. No binary-bearing listings committed.

## Phase 14 — host C models and dynamic XDATA catalogue

See [current phase14](consolidated/CURRENT_PHASE14.md), [report](phase14/REPORT_PHASE14_RU.md) and [handoff](phase14/HANDOFF.md). All 25,181 classified W1 instructions translate to compilable host C; 19 independent entry projections tested. Dynamic domains: 224 conditional singleton, 515 bounded, 440 unresolved among previously unknown MOVX sites. Generated full C/IR and detailed tables remain owner-local. Not a target firmware build, no hardware operations or release approval.
