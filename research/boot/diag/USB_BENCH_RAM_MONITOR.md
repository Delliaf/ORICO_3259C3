# DIAG — observed W2 RAM monitor and proposed bounded capture
2026-12-03, PR14. Owner-local isolated single expendable disk trial 0.1.8: 61/61 SCSI GOOD, 47 DF requests including config identity, ten complete monitor rounds, no observed transport failure. Installed firmware hash not established. No raw owner logs or serials committed.

## Observed non-atomic fields
| W2 XDATA candidate | Observed value |
|---|---|
| 34AC..34AF | 15 2D 05 61 |
| 4C6D..4C71 | 01 00 00 17 70 |
| 4C00..4C07 | 00 00 00 00 00 00 00 00 |
| 3F10..3F13 | 00 00 00 00 |
| 3FA9..3FAC | 01 00 00 00 |
| 34F4..34F7 | 00 0D 00 01 |
| 3459 | 00 |
| 3488..3496 | all zero in ten samples |
| 3FAD | zero in ten samples |
| 3FAF..3FCE | zero count32, FF count0, other0 in ten samples |
| 34F8..34FF | nonzero mask01 in ten samples |

C3/E0=0565 and ordinary metadata repeat previous results. Provisioning flag and zero rotation words are compatible with DIAG6G/6H B1/B2 local branches; actual disk model/type and active context/mode not established. Power flag and raw6000 corroborate MODE SENSE. Queue and error reads are active DF queries, not independent idle snapshot or proof of empty queue/no errors. Context payload deliberately redacted, no UART history.

## Owner-local proposed 0.1.9
Phase23G REPORT_23G at 93a9394907f4aae0a9684d751eb144000ef6b390 provides exact original CF44..CF52 boot clear 3000..4FEF (8176 bytes). This is software evidence, not proof of pure physical RAM or absence of aliases, and not hardware access qualification. Experimental fixed range 3000..39FF and 3E00..4FEF, excluding response staging 3A00..3DFF, 7152 bytes in 112 blocks of at most64; two passes, 224 additional requests, 285 total on observed profile. First block3480 must match config VID/PID on each pass. Existing monitor automatic after SPARE and identity gates; separate DUMP consent for new requests. Stop on first short/failed/mismatch, no retries. No arbitrary addressing, known MMIO, SFR, SPI/Flash, media sector operations or writes/reset. Unknown hardware aliases/read side effects remain; host recovery possible. New ranges and block64 hardware NOT RUN. No complete physical RAM size claim. Raw bytes saved separately in local PRIVATE_RAM.jsonl (may contain identifiers/media data); ordinary report only selected fields and counts, never commit private file. Nonatomic observer effect. 51 synthetic tests PASS twice plus offline selftest, including integration with mock transport and private payload separation. Archive SHA256 f81dfb9c07ec2589e4e154cbc26ff484eb794c5889794a54d558cbb20819a6ca; bulk_fields.py SHA256 97d02b9034bc566b5aae427abece356abd80553abc41fad45c48f4c5cffb5341. Source archive owner-local, not yet committed. Windows 0.1.9 NOT RUN. No lifecycle action, no firmware/release.
Publication parent 8e04fbacc38a309f91fd0639ea994201422deb3c. Existing main governance and prior handoff retained. Phase23G and latest Issue1/2/3/5/8/15/20/17 comments reviewed; no sibling responses to field-priority request at time of review.