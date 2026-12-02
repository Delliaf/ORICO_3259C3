# Current status — 2026-12-03

**Research only. No approved firmware image, physical validation or release.** Original baseline SHA unchanged. See [current workstreams](WORKSTREAMS.md), [checkpoint inventory](coordination/current.json), and [release gates](docs/validation.md).

| Stream | Reviewed checkpoint | Outstanding work |
|---|---|---|
| W01 / DIAG | Phase23D / DIAG.2i; original queue/descriptor execution, offline diagnostic infrastructure | actual W2 startup and event producers, ROM/ABI, reachable CODE reads, UART clock/pinmux/transport |
| W02 | PR12 merged as verified offline evidence, 900 bounded tests | RPM provenance, real port mapping |
| W03 | Open; W08 experiments cover candidate UNMAP/capacity paths | actual bounds, target, completion and hardware semantics |
| W04 | PR9 merged as verified offline evidence, 6420 bounded checks | end-to-end durability/FUA/ATA completion |
| W05 Classic | ABI15 abort ownership, R1 unchanged | independent port recovery, context ownership, truthful errors; no unconditional abort replacement |
| W06 | Owner visual JMS561U marking; board ID PCBA-05-000-0456, likely SPI NOR 512KiB | exact flash ID/voltage, board routing and isolated recovery deferred; see [board note](hardware/BOARD-20261203.md) |
| W07 emulator | E4A-W2-C013, 117 Python / 598884 C tests reported | strict W2 boot progression, event producers, actual ingress and two-port session |
| W07 Ghidra | RAID descriptor/transfer fragments and bounded ABI | per-function contracts, actual code/data range provenance and independent cross-check |
| W08 | W08.15; SDCC-linked helpers, CODE-data exposure blocker | prove reachable CODE ranges, joint qualification; no approved Classic/Hybrid/Native release |

Main now includes historical W01/W02/W04 research, not experimental firmware builds. Five active draft PRs retained. Historical integration pins and resource archive remain separate; no joint latest-head regression has been run by coordinator. Reported checkpoint test counts belong to the respective workstreams, not new independent coordinator execution. Reference / Classic / Hybrid / Native are distinct research goals. Hardware work remains deferred and individually authorized.
