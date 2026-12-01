# Validation and release gates

See audit §10 for T01–T14. Research-only builds are not installation recommendations.

- G0 Input: two independently read dumps equal and SHA-256 verified; physical capacity and complete external programmer backup confirmed before flashing.
- G1 Static: exact byte preconditions, addresses and bank policy; no unrelated changes; CRCs and metadata independently verified; original config preserved.
- G2 Offline: synthetic tests for HDD/SSD combinations and LUN mapping; UNMAP invalid/overflow/capacity cases; flush/error state tests with stated model limitations; deterministic outputs.
- G3 Recovery: identify SPI voltage and marking; disconnected sacrificial media; proven recovery/restore drill and original hash after readback. No live production disk.
- G4 Hardware: separate test media, isolated bench, both ports, UASP/BOT as applicable; USB disconnect and controlled power cuts; check confirmed writes against independent oracle, flush/FUA completion, errors and second-disk isolation. Run only with explicit owner approval.
- G5 Soak: 24–72 h mixed workload as audit proposes, compare hashes and error counters; document failures and negatives. Unexplained mismatch blocks release.
- G6 Release: independent reviewer, precise compatibility matrix, versioned manifest, rollback and owner approval.

Never infer physical durability from USB traces or SMART alone. Power loss cannot be made fully safe in software without adequate energy reserve. Record test provenance, dates, trace hashes and limitations. CI only offline; real hardware tests manual.
