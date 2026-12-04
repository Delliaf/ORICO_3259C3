# Открытые вопросы после фазы 11

| Приоритет | Работа | Что уже известно | Что требуется для закрытия |
|---|---|---|---|
| P0 W05 | Global reset/one-port isolation | 59FC→9A62; 1BBA→234D; mode2; FCD8 gate | A189→8FB7/985B→9CB1, E7C9/AD3A, A6 origin, prove quiesce/recovery/no false GOOD; isolate ports, physical evidence |
| P0 W06 | HDD rail power | GPIO/pad operations, IDDQ distinction | physical marking/schematic, isolated measurement of enable polarity, protection, reset behavior; owner approval |
| P0 W04 | WRITE/NCQ/FUA/FLUSH | FIS staging, tags, masks, sense, response | exact event producer/association, real SATA completion, durable barrier, abort/race cases |
| P1 W01 | W1 bank0 graph | 49.16% candidate code span | trace unresolved callbacks and switch entries, classify code/data, do not add ungrounded seeds |
| P1 W01 | W1↔W2 interface/ROM | different init ranges, no offset proof | identify real hardware bridge/ABI; independent ROM evidence, no destructive recovery on target |
| P1 W01/W06 | SPI bank mapping | byte-perfect baseline, two stored bank structures | physical capacity, mapping/boot selector, validated backup and recovery |
| P1 W01 | NVRAM and host tools | config envelope, generic and 56x response offsets, MFG blobs | actual target field consumers; complete host read/verify paths; no writes to hardware |
| P1 W02/W03 | Identity/TRIM | F01/F02/F03 existing findings | RPM provenance, LUN/port, high LBA/bounds and error completion |
| P2 W07/W08 | Reproducible C/IR integration | standalone local fragments and codec | stable ABI/structs, compile/link test, equivalence and validation gates; not standalone replacement firmware |

No release approvals. Coordinator allocates global F IDs and controls main. Next bounded W01 step: E7C9/AD3A plus complete b0 recovery callback chains, then dynamic W1 roots/ROM linkage. No hardware commands without particular owner approval. Do not repeat already verified codec/CRC analysis except regression. This is a work queue, not a running task or promise.
