# W01 Phase 15 handoff

Read REPORT_15A_RU.md, REPORT_15B_RU.md, REPORT_15C_RU.md, abi_contract.csv and project/README.md. Baseline 105.1.0.7 SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. From complete owner-local archive root:

```
python phase15/reproduce.py . /path/to/binaries_only.zip /empty/out
make -C phase15/project target-probe BUILD=/path/to/temp/target
```

First command runs host only and checks original image equality without emitting an SPI image. Second is blocked in current environment: SDCC unavailable. It is an isolated probe, not release build. Commit checkpoints: 15A b9fd4f85f62769db645f6c28c8295a7b9053a2b6; 15B 37153483debe4d7005be33f8eeceb7482257aa13. Phase15C includes independent C modules, ABI notes, verification and explicit blockers.

Next small stages: (1) establish offline SDCC + assembler environment and inspect ABI probe map/code size; (2) resolve W2 FE pointer page source and refine W1 remaining 362 unbounded address domains under conservative CFG assumptions; (3) classify W2 residual 2609 bytes with provenance; (4) independent C for bounded FIS/copy/queue functions, compare with original references; (5) prove original calling conventions/ROM ABI and layout before linker integration. Preserve all original behaviors and individual settings, UASP/BOT and error reporting. No physical operations or new F IDs. W04/W05/W06/W08 own independent validation gates; do not merge or deploy based on host tests.
