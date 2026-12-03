# W01 — единая карта исследования ORICO 3259C3

Актуальная точка входа после фазы 11. Проект 0565, 105.1.0.7, USB 152D:0561. Статус: **research-only, не прошивать**. Исходная SHA-256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`. PR #14, ветка research/W01-mptool-deep. Предыдущие материалы сохранены без изменений; этот индекс задаёт актуальную последовательность чтения. Ссылки ниже — относительно корня полного локального архива; в GitHub phase2–11 находятся под research/boot/. Полные generated таблицы, proprietary decoded code и источники производителя остаются owner-local.

## Быстрый старт
- [Ревизия целостности](INTEGRITY_RU.md), [карта доказательств и уточнений](EVIDENCE_RU.md), [нерешённые вопросы](OPEN_QUESTIONS.md).
- [Фаза 11 и передача](../phase11/HANDOFF.md), [отчёт](../phase11/REPORT_PHASE11_RU.md).
- [Воспроизведение всех фаз](REPRODUCE.md), `reproduce_all.py`, `verify_history.py`.
- `evidence_catalog.csv` объединяет поля ранее существующих таблиц; не сливает несовместимые адресные пространства и не снимает неопределённость. `file_catalog.csv` — полный перечень 229 сохранённых исходных артефактов и новых документов, категории и SHA-256, не включает себя/финальный манифест.

## История фаз

| Фаза | Канонический отчёт локального архива | Что установлено | Что не установлено |
|---|---|---|---|
| 1 | [research/REPORT_RU.md](../research/REPORT_RU.md) | W1 codec, extents, checksums, roundtrip | SoC map, physical flash |
| 2 | [phase2/REPORT_PHASE2_RU.md](../phase2/REPORT_PHASE2_RU.md) | W1 graph, DLL API, MFG 4020/4021 | ROM, complete NVRAM |
| 3 | [phase3/REPORT_PHASE3_RU.md](../phase3/REPORT_PHASE3_RU.md) | callback lists, switch, vendor logs, VBUS | rail semantics |
| 4 | [phase4/REPORT_PHASE4_RU.md](../phase4/REPORT_PHASE4_RU.md) | 31 blocks, comparative XDATA, IDDQ | physical GPIO map |
| 5 | [phase5/REPORT_PHASE5_RU.md](../phase5/REPORT_PHASE5_RU.md) | pad snapshot/restore, GPIO, COPY | physical pin assignments |
| 5 FINAL | [phase5/completion/REPORT_PHASE5_COMPLETE_RU.md](../phase5/completion/REPORT_PHASE5_COMPLETE_RU.md) | F787 provenance, E6, COPY callbacks, b1 graph | physical selectors |
| 6 | [phase6/REPORT_PHASE6_RU.md](../phase6/REPORT_PHASE6_RU.md) | IRQ vectors, RAM init, VBUS callback | inter-window map |
| 7 | [phase7/REPORT_PHASE7_RU.md](../phase7/REPORT_PHASE7_RU.md) | contexts 64×8, dual DPTR, FIS staging | actual DMA, queue capacity |
| 8 | [phase8/REPORT_PHASE8_RU.md](../phase8/REPORT_PHASE8_RU.md) | context lifecycle, SATA→sense, bitmap consumers | durable completion |
| 9 | [phase9/REPORT_PHASE9_RU.md](../phase9/REPORT_PHASE9_RU.md) | tag/LUN lookup, command buffer, FLUSH gate | physical NCQ/FUA |
| 10 | [phase10/REPORT_PHASE10_RU.md](../phase10/REPORT_PHASE10_RU.md) | W1 event handlers and shared reset candidate | reset cause/rails |
| 11 | [phase11/REPORT_PHASE11_RU.md](../phase11/REPORT_PHASE11_RU.md) | FC02 mode2, FCD8 consumption, b1 srst tail | retention, reset, full port recovery |

## Навигация по подсистемам

| Подсистема | Начинать с | Дополнение |
|---|---|---|
| Image / codec / CRC | research/tools/window1_codec.py, research/summary.json | phase2/vendor_compare.py; W08 independent builder; compact copy remote_snapshot/window1_codec.py |
| W1 graph / callbacks | phase2/out/bank*.functions.csv, phase3/out/w1b*_edges.csv | phase5/completion/out/new_cfg_local.csv, callback_chain.csv |
| Register atlas | phase4/out/register_dictionary.csv, phase4/semantic_map.csv | phase5/semantic_delta.csv, phase10/out/w1_event_refs.csv, phase11/out/reset_refs.csv |
| GPIO / LED / COPY | phase5/REPORT_PHASE5_RU.md, completion report | phase4/semantic_map.csv; phase11 FCD8 caveat |
| VBUS / PHY / IRQ | phase3 §3, phase4 §2, phase6 report | phase6/out/vectors.csv, irq_dispatch.csv |
| SATA FIS / transport | phase7 report and semantic_map.csv | phase8 lifecycle / phase9 boundary |
| Tags / sense / NCQ / FLUSH | phase8 and phase9 reports | W04 PR #9 (not merged); F05/F06 open |
| Global reset / port isolation | phase10 and phase11 reports | W05 PR #11 and issue #5; F07/F08 open |
| NVRAM / tools / MFG / ROM | phase2 §4–6, research/docs/configuration_map.csv | phase3 §4; no exact register manual/SDK found |

## Policy and provenance
No hardware validation. No original proprietary data in Git; local_only is owner-only. Keep raw/decoded binaries separate from published scripts and metadata. No broad GPIO mask edits or suppression of protective recovery; maintain honest error status and per-LUN isolation. The coordinator owns global registry F01–F08, main status, release gates. This index does not change those findings or approve deployment. Snapshot from GitHub is historical; do not confuse it with local archive root or use it as standalone build tree.
