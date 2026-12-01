# W01 — фаза 4: сравнительная карта XDATA JMS5xx

2026-12-01; issue #1, draft PR #14, `research/W01-mptool-deep`; parent `5e6625fd76f966a8b8cd7d6b07c783d0d640c5dc`. Baseline ORICO 105.1.0.7 SHA-256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`. Только офлайн, без запуска заводских EXE/DLL, устройства и патчей. A = точные байты/локальный тест; B = интерпретация; C = неизвестно. Адреса W1 — смещения декодированного блока при origin=0 (не доказанная CPU-карта), W2 — CPU, flash +0x10000/+0x30000; MFG — смещения code payload; 567/578 — кандидат CPU origin 0x4000.

## 1. Источники и метод

Использованы ранее предоставленные `JMS56x-main.zip`, `Jms561-fw-update.zip`, `FwUpdateTool_v1_19_17_6.zip`, `JMMassProd2_v1_16_14_1.exe`, оригинальные два одинаковых дампа ORICO. Скачивать CE702 повторно не требуется: в архиве уже есть 256-KiB версии 107.1.0.3 (2018) и 107.1.0.4 (2024). Это локальные архивные версии, не доказано совпадение с оригинальными короткими файлами из интернет-каталога. SHA каждого входного файла и среза кода в `out/summary.json`.

31 область кода: 3 ORICO (2 W1 + один уникальный W2), 2 MFG, 6 блоков из 3 JMS561/561B (CE702 и Radxa 8.1.3.6), 13 уникальных code payload JMS578, 7 JMS567 candidate. Дедупликация по SHA payload внутри 57x; для 561 доноров подтверждены обе одинаковые копии, W1 inner checksum, W2 outer CRC. MFG: ранее подтверждённые CRC и хеши. JMS578: пакетная структура с magic на 0x200, payload [0x400,0xC400), кандидат CPU origin 0x4000 на основе внешней методики и согласованных вызовов. Хеш конкретной опубликованной исследованной прошивки 0103 не совпадает с нашими срезами; не утверждаем точное совпадение сборки. JMS567: [0,0xC000), origin 0x4000 — структурная гипотеза, не аппаратная верификация. CRC для 567/578 не проверена. JMS551, неполный сдвинутый дамп JMS565 105.3.1.2 и непроверенные JMS561U исключены; недостающие данные не подставлялись.

Метод: `register_compare.py` восстанавливает известные границы инструкций W1 phase3, W2 W04 (28 562 инструкции, 0 overlaps), консервативные векторные графы доноров. Никаких переносов адресов функций между версиями. Извлекает непосредственные `MOV DPTR,#addr; MOVX`, записи immediate, RMW AND/OR/XOR, проверки битов/масок. Ключ сопоставления — (XDATA address, operation, operands), не доказательство одинаковой аппаратной функции. Полный hash точной последовательности в локальной таблице; смещение относительного перехода в ключ не входит. Сырые совпадения отдельной колонкой, не смешивать с candidate-aligned. Generic trace не распознаёт все inline data/ROM/callback у доноров, поэтому возможны как пропуски, так и неверные candidate boundaries. Нулевая выборка не означает отсутствия обращения. Дополнительный локальный проход отслеживает DPTR/A после MOV DPTR,#imm до перехода/вызова/альтернативной прямой точки входа/неизвестного состояния; не моделирует аппаратные эффекты SFR, контекст косвенных входов и динамические указатели.

| Показатель | Результат |
|---|---:|
| Сырые шаблоны во всех блоках | 66 510 |
| Шаблоны с кандидатными границами инструкций | 11 220 |
| Уникальные ключи ORICO | 2 071 |
| Ключи ORICO с совпадающим адресом и операцией/операндом в другом блоке донора | 590 |
| Различные адреса таких ключей | 452 |
| Локальные DPTR-observations во всех блоках | 18 257 |
| Локальные DPTR-observations ORICO | 6 987 |
| Объединённые кандидатные MOVX sites ORICO (dedup by image/PC/address) | 7 046 |
| Различные XDATA адреса ORICO в объединённой карте | 1 607 |
| Адреса ORICO, встречающиеся в хотя бы одном доноре | 730 |

**Не все адреса XDATA — MMIO**; часть XRAM/структуры данных. Совпадение адреса само по себе слабее совпадения операции и маски. Сравнение CE702: W1 230 общих ключей из 288 (2018) и 268 (2024); W2 264 общих из 274/272. Состав кандидатных графов неодинаков; отсутствие ключа не доказывает удаление функции. Исправления и совместимость не установлены.

## 2. Сильное соответствие USB3 IDDQ: 7280 bit5 / 7072 bits0:1

A: ORICO W2 CPU `CC4F 90 72 80 E0 20 E5 18` читает XDATA 7280, пропускает тело если bit5 установлен. `CC56 90 70 72 E0 54 FC F0` очищает два младших бита 7072; `CC5D 90 72 80 E0 44 20 F0` устанавливает bit5 7280. Вызов DDAE, аргумент R6:R7=AFBB на CC67, прямой вызов logger D6EF на CC6B. CODE AFBB содержит `u3_enter_iddq_all`.

A: W2 CPU D0D9 вызывает DDAE, D0DC загружает AFCD (`u3_exit_iddq_all`), D0E0 вызывает тот же D6EF. `D0E3 90 70 72 E0 44 03 F0`; `D0EA 90 72 80 E0 54 DF F0`. Порядок противоположных операций доказан. `D8C3` три последовательных RMW 7072: OR03, AND FC, OR03; D8D2 RET. Это вызывается из D735 (путь VBUS фазы 3) и B80A. B80D и C6B7 тестируют bit5 7280 и в зависимости от него выбирают callback D626 или BECE, изменяя 346C/bit0D. Не выводить физическую длительность, полярность выводов, PHY lock, аппаратный reset или корректность транзакций из тестов RAM.

A: все 13 уникальных JMS578 payload имеют candidate-aligned `90 72 80 E0 54 DF F0` и `90 72 80 E0 44 20 F0`. В SelfPower 00.01.00.03 кандидат CPU 4F1F/6043 очищают, 60D2 устанавливает bit5; raw-only на 5078/507E последовательность `7072=01`, затем OR20 7280; она не входит в векторный граф. Внешний отчёт [dacevedo12/jms578-usb2-fix](https://github.com/dacevedo12/jms578-usb2-fix/blob/main/research/FINDINGS.md) для другой сборки указывает на USB3 PHY и 7280 bit5, сравнение USB2/USB3 snapshot. B: название и сравнительная логика убедительно связывают наш 7280 bit5 с USB3 IDDQ, не с физическим питанием HDD. Семантика каждого бита 7072 остаётся открытой. Никаких USB PHY-патчей ради Always On.

A: в 561 W2 2018/Radxa присутствует AND DF 7280; OR03 7072 во всех 3. JMS567 full dump (SHA в inventory) candidate CPU E796 OR03 7072, E79D read 7280, E7A1 JNB ACC.5, E7A4..E7A7 AND DF 7280; затем 7074 обнуляется и читается до значения >=0x1E. E7A4 не входит в список строго literal-MOV-DPTR idioms, но инструкция и контекст проверены вручную. Не считать 7074 измерителем времени без аппаратных данных. B: совпадение адресов, масок и последовательности в 567 подкрепляет общую PHY-группу. C: физический origin и аппаратный доступ неизвестны. В JMS567 16-байтовые векторные stubs начинают с LCALL 4200, при origin 4000 target совпадает с пакетом offset 0200 и связной 8051 подпрограммой, включая RET; в 6 коротких файлах на 4213, full dump на 4231/4237. Не доказано, что весь образ не имеет других закодированных областей.

## 3. GPIO — мультиплексор и LED отделены от силового питания

A: W1 bank0 `844B..84E2`, ранее известная проверка, теперь связана с конкретными индексами:
- FB03 <- 06, FB08 <- 13; сохранить FA06/FA13; обнулить оба; FC8A <- 32.
- CODE 862D `aGMUX_BOND = ` загружается на 8479; читается FBFF, младшие 2 бита должны быть 3. При ошибке ветвь на 849E self-loop.
- CODE 865B `G GPIO-3/8 = ` загружается на 84A0. Читаются FAA6/FAB3; при ненулевом значении любого — 84D4 self-loop; при обоих нулях исходные FA06/FA13 возвращаются, RET. Те же привязки FB03/FB08, FA06/FA13, FAA6/FAB3, FBFF в bank1.
- B: FB00+logical_index выглядит как таблица выбора pad/function, FA00+mapped_index — конфигурация/управление, FAA0+mapped_index — считываемое состояние; доказано соответствие в одной проверке, не полная спецификация. FBFF low bits — bonding check. Не отключать проверку и не назначать физический пин/полярность по одному номеру.

A: различие bank0/bank1 FB09: bank0 `86CC 90 FB 09 74 09 F0`, bank1 `15F0 90 FB 09 74 03 F0`. В CE702 2018/2024 и Radxa соответствующая запись 09. Это доказанное различие конфигурации выбора, не доказательство назначения GPIO9. FA09 <-08 bank0 86E3; в трёх 561 W1 образах FA09 <-18. Нельзя считать 08/18 уровнями HDD rail без board-level evidence; таблицы/режимы различаются.

A: W1 bank0 CODE 868D `g led s`, 8697 ` sts=`; direct refs 921A/9226, logger 9CEA. 922D вызывает A228, который вычисляет XDATA EBC6+SFR96. A212..A227 вычисляет DPTR=FA00+XDATA[EC86+R7] (R7=SFR96 в caller); A21A..A227 используется также с ECA4+SFR96. 921A..926A пишет 08 в выбранный первый адрес при status==1, иначе 09; во второй адрес всегда 09. 64 bounded tests, отдельные таблицы с индексами 0..3, статусы 0/1/2/FF, разные pad values; логгеры/форматирование stub. EC86/ECA4 — **рабочие таблицы XDATA**, не доказано EEPROM storage. Из 9F90 и 9F99 известна инициализация первых элементов, в том числе EC86=0, ECA4=1, EC87=0A, ECA5=0B. Функция относится к индикации, а не обязательно к HDD power. A492/A49A пишет 08/18 FA0D по условию — семантика пока C. Для W05/W06: использовать physical rail tracing, не патчить FAxx широким диапазоном.

## 4. Архитектурное разделение областей и FC02

A: literal-only candidate map W1 558 distinct addresses, W2 689, intersection=0. После локального tracking W1 668 адресов D203..FFEA, W2 939 адресов 0000..7E2D, intersection=0. Такое же разнесение в 561 donor W1/W2. В W2 встречаются 561W2, 567, 578 и MFG адреса/операции; W1 в выборке совпадает по адресам только с 561W1. Например 0002 bit4 проверяется в ORICO, 3 donor W2 и двух MFG. B: сильная поддержка различного назначения XDATA областей, не доказательство разных физических ядер, переключателя банка или полного отсутствия общих адресов через динамические указатели.

A: W1 FC02 читается/записывается в обоих банках ORICO и каждом из 3 CRC-validated 561 W1. FF: bank0 MOVX write 6239, bank1 2727; 02: bank0 AAD1, bank1 2354. У доноров также FF и 02 (sites в `local_xdata.csv`). FC3D <-87 обычно рядом с записью FF, ORICO bank0 6233; bank1 reset 22B7 записывает CF (из фазы 2). FC3C <-80 в обоих ORICO W1 и трёх донорах; <-60 в bank1 235A и CE702 2024 ADE0, сразу после FC02=02. B: FC02 — общий селектор программного режима, FC3C/FC3D связаны с инициализацией/переходом. C: не доказана физическая роль, не делать предположений о переключении SPI банка или reset polarity.

## 5. Проверки и артефакты

Python 3.13.5. `fragment_checks.py` — новый ограниченный VM, исполняет исходные байты, модель обычной RAM и carry, без timing, USB/SATA transactions, регистров с side effects, IRQ или hardware. 9/9 tests pass, exit 0. 131456 bounded combinations: 65536 enter + 65536 exit (все пары начальных byte values), 256 7072 RMW, 64 GPIO bonding + 64 LED lookup. Дополнительно тесты строк, разделения raw vs aligned, DPTR high increment/alternate direct entry, счётчиков. Stubbed helper calls перечислены в коде; тест не доказывает полный эффект DDAE/logger и не подтверждает работоспособность прошивки. No patch, no flashing, no hardware proof. Текущий граф ORICO не расширялся; повторное использование phase3/W04 evidence.

`out/register_dictionary.csv` — 1607 address rows, site counts deduplicated and per-family support counts. `out/cross_registers.csv` — 2071 keys ORICO with matching donors. `out/focus_registers.csv` — selected pattern sites. `out/local_xdata.csv` — 18257 local observations. `out/idioms_local.csv` — 66510 raw/decoded pattern rows (owner-local), pattern SHA and addresses, not raw firmware. `out/summary.json` — hashes & counts, `out/family_overlap.csv`, `out/tests.txt`; `selected_pseudo.c` — manually reconstructed fragments, not firmware source; `semantic_map.csv` — proposed names and evidence grades, no new F IDs. Only aggregate map and curated evidence/tools in Git; full generated evidence stays owner-local. Historical phase files unchanged.

## 6. Next bounded steps

1. W05: trace W2 D626/BECE and D2DB/D53F, 7072/7280 IDDQ distinct from HDD rails; preserve USB recovery. Trace each port's reset and error completion independently.
2. W01/W06: map FB00+index and FA00+/FAA0+pad via identified GPIO3/8 and bank-specific FB09; locate all dynamic writers and configuration source; correlate against actual PCB traces/polarity in approved isolated tests. No broad register patches, no disabling electrical protections.
3. W01: extend donor graphs using verified inline switches/callback mechanisms, compare full CE702 function signatures and exact provenance; no inference of removed functions from incomplete CFG. Decode actual shifted dump only from missing data or verified complete backup. Map code-space/ROM interface; full SDK and Mask ROM still not available.
4. Independent review before integration; no release approval.
