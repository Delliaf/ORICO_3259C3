# Offline tools

Original audit 0.1 used Python 3 standard library. Run from repository root with your local baseline ZIP (not committed):

```sh
python tools/verify_baseline.py local/input/binaries_only.zip
python tools/audit.py local/input/binaries_only.zip local/results/audit-0.1
python tools/test_fragments.py local/input/binaries_only.zip
```
Generated disassembly/edges can be large; regenerate locally. Selected small audit tables are under docs/audit/0.1. The analyzer is version-specific and its heuristics are not full decompilation. Never invoke device I/O from these scripts. See original audit §12.

For a firmware-free check: `python -m unittest discover -s tests -p 'test_*.py' -v`. This is a decoder/VM smoke suite, not a baseline or hardware test. CI runs only offline checks. The archived analyzer itself is unchanged; run the explicit baseline verifier first.
