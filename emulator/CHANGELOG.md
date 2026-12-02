# Emulator workstream changelog

2026-12-02 — E0: SHA/CRC, two-bank Window1 codec intake and immutable Window2 views. Source checkpoint a254c9fa9430ade6d9fa3716029f74502a7e7f27; docs checkpoint c85ab06f92edf518d2054cbefbd01b5e909aa201. 9/9 Python tests PASS. Original image NOT RUN.

2026-12-02 — E1: exact Phase14 helper header, runtime native 8051 decoder, strict faults, opaque ABI, Python probe/CLI, one-command native build, 8 C groups (567640 step/trap checks) and 13/13 Python tests PASS. Sanitized C rerun PASS. Source/test checkpoint 7687ba151a844511125be79b7a862fb3de1e4a64. No physical validation. All work scoped to emulator/. See docs/E0.md, docs/E1.md, docs/scenarios.md. Next E2; no merge or release.
