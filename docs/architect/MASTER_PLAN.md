# Master plan v1.0

Цели не последовательная монолитная лестница. R0: Original Reference — проверяемый intake, lossless W1/W2, checksums, config, reproducible annotation, baseline immutable; scope неполной физической карты явно обозначен. R1: Classic — малые профили (identity, idle policy, data-path recovery/FLUSH, UNMAP и cache при доказанной необходимости) по зависимостям, не обещать отдельный release каждого. R2: Hybrid — семантически эквивалентные target replacements, затем отдельно исправления; bank-aware placement, CODE-as-data, ABI, IRQ, cross-regression. R3: Native — полная самостоятельная целевая link/boot и transport/ATA/recovery, аппаратный HAL/ROM contracts, verified physical handover, устранение зависимости от оригинального внешнего executable; не переименовывать current nas-native builder в готовую Native.

Порядок работы: (1) закрепить каноническую базу оригинала и lifecycle interfaces; (2) параллельно доказать owner/tag/generation, IRQ, accepted IDENTIFY->RPM и capacity, error latch до diagnostic clear, actual FLUSH/FUA/NCQ completion, cache, reset/peer isolation; (3) независимая квалификация узких Classic профилей, не ждать полного ROM/Native если их пути не затронуты и это доказано; (4) последовательное принятие модулей Hybrid, target compiler/placement/ABI/full affected tests; (5) Native boot, W1/W2, hardware/ROM, complete subsystem coverage, link, autonomous virtual sessions; (6) G3 recovery drill, G4 isolated hardware, G5 soak, G6 review+owner approval для каждого deployable profile, только с отдельным consent.

| Блокер | Original ref | Classic | Hybrid | Native |
|---|---|---|---|---|
| checksum/config/identity baseline | обязателен | обязателен | обязателен | обязателен для compatibility |
| owner/generation/error/FLUSH/cache/UNMAP/peer | документировать | affected path + общий риск сохранности | affected + end-to-end | все |
| CODE-as-data, stack/ABI/IRQ | документировать | изменённые диапазоны/контексты | все заменённые | весь target |
| physical power/parking | документировать | при power claim + safety | при power claim + safety | все |
| ROM/full mapping/inter-window | неизвестные допустимы в ref | только влияющие на безопасность/изменения | применимые | полное закрытие требуемых путей |
| external backup/restore, G3–G6 | без установки не требуется | обязательны | обязательны | обязательны |

Нельзя продвигать заведомо опасный baseline-derived profile как безопасный, даже если исправление иного дефекта доказано. Current F05 local counterexample blocks deployment until risk resolved or proven inapplicable to exact profile/use; scope exceptions документируются доказательствами, не обходом gates. LEAD управляет последовательностью внутри плана, ARCH только при смене стратегии. AUDIT ведёт открытые блоки, W08 связывает точные image hashes. Оценка по METRICS, не суммарным процентам. 
