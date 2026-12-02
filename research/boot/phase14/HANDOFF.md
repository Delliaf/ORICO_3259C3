# W01 Phase14 handoff

Baseline 105.1.0.7 SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Existing PR #14 parent deb3166513aada63a624ded031170977e31a8cb5. Full owner-local archive root contains phase13 IR and all prior dependencies. From extracted archive:

```sh
python phase14/reproduce.py . /path/binaries_only.zip /new/empty/output
```

Python 3 and host GCC required. Temporary shared objects/test binaries are deleted automatically. No device I/O; no vendor executables; no flashable output. To compare, use SHA256 of files under `out` and `out_multi` (same GCC version for compiler string). Git source files are under `research/boot/phase14`; owner-local phase13 IR/edges and phase2/audit.py required for reproduction. Generated full C source, register inventory and bitmap tables remain owner-local. See REPORT_PHASE14_RU.md for scope.

Primary outputs: `out_multi/dynamic_domains.csv` (224 singleton, 515 bounded, 440 unresolved), `out/register_inventory_LOCAL.csv`, `out/bank{0,1}_lift_LOCAL.c`, `out/{model_tests,lift_tests,domain_tests}.json`, `out/alu_tests.txt`. 138496 model cases, 11008 lift cases, 2048 sampled domain observations, 262144 arithmetic cases. Compile host C only; no target replacement. 19 independent entry projections and full machine-level C lift are different artifacts.

Next: specialize 440 remaining dynamic sites with interprocedural arguments/returns and index constraints; resolve register banking and ROM ABI by external documentation/approved isolated hardware evidence. No unapproved hardware commands. W04/W05/W06/W08 retain independent durability, isolation and validation gates. W01 stays open; no production image.
