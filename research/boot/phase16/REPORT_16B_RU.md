# Phase16B — остатки W2, условная адресация W1 и общая проверка

Baseline 105.1.0.7 SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Все адреса CPU/XDATA/SFR шестнадцатеричные; W2 flash offset +10000/+30000. Phase16A parent 602248a66470dca2801feb81d30418b21a7256c4. Только офлайн, без модификаций образа.

## W2: структурная классификация 2609 residual bytes

| Категория | Байт | Доказательство |
|---|---:|---|
| Inline-константы | 68 | 17 вызовов 5A62, helper использует адрес возврата, копирует 4 байта |
| Inline switch | 163 | 4 таблицы 18F6,246D,48F1,5CF2; 47 ключей и 4 default, все цели в известных границах |
| USB-дескрипторы | 596 | bLength, wTotalLength, границы вложенных дескрипторов, BOT=50/UAS=62 |
| Кандидат таблицы sense | 195 | CPU 5BEB..5CAD, 65 троек, арифметика 5682..56C2; конец предполагается по следующей строке, границы входного индекса не доказаны |
| ASCII-кандидаты | 442 | печатные строки/служебные данные, полный граф consumers неизвестен |
| Таблица one-hot | 8 | DE75..DE7C, 01 02 04 08 10 20 40 80, буквальные DPTR references |
| Нули | 9 | 58CC..58D4, смысл не установлен |
| Orphan code candidates | 842 | 19 диапазонов, 410 инструкций повторно закодированы, все прямые цели на известных/локальных границах; входы не доказаны |
| Unknown | 286 | 58D5..5900 (44), 6C0C..6CD3 (200), C3D4..C3FD (42) |

Не добавлены новые достижимые корни: сохраняем 28953 инструкции/54580 байт исходного кандидатного CFG (95.44% от 57189). Все 2609 остаточных байт разделены на непересекающиеся диапазоны. 842 байта не объявляются гарантированно исполняемыми. Структурные проверки дескрипторов не доказывают, какой дескриптор реально выдаётся USB-хосту.

## ABI generic pointer FE

13 прямых LCALL к 59F7/5A10 в графе. Семь имеют ближайший синтаксический writer R3,#01 (в т.ч. 2F30/3A/44 используют один writer), шесть — R3,39. Это локальные свидетельства, а не все-путевое доказательство. Нет обнаруженных прямых операндов A0..A7 (традиционный P2/его биты) в 28953 инструкциях. Нельзя вывести старший байт FE, исключить другие входы или утверждать, что FE мёртв. Не изменять host-reference trap для 5A07/5A30 до получения доказательства. ROM ABI не восстановлен.

## W1: уточнение анализа и условные адреса

`refine_flow.py` добавляет фильтрацию CJNE (включая carry), DJNZ и JB/JNB для отслеживаемых байтов, не меняет модель вызовов и неизвестных входов Phase15. 131072 конкретных CJNE, 128 finite-domain checks, 12288 битовых сценариев, 512 DJNZ, всего 144000 проверок. Сравнение всех 4318 доменов: 4318 identical; 3369 singleton, 587 bounded, 362 unresolved. Число worklist steps уменьшилось с 157533 до 148954. Это отрицательный результат для гипотезы о потере точности только на ветках. Полный regression Phase15 test_flow15: 15 сценариев, 65536 DPTR increments, 2048 наблюдений исходных инструкций PASS.

Дополнительный вход-гипотеза b1:1B5A (ожидание FB20) имеет внутреннего предшественника 1B5E, поэтому отсутствовал среди roots по отсутствию предшественников. `audit_w1_conditional.py` подаёт TOP на этот отдельный вход и получает 20 однозначных XDATA addresses для ранее непропагированных MOVX. Проверены 256 VM executions при FB20=0. Вход не установлен, поэтому отдельно от глобальной карты. Также точная последовательность загрузочных циклов A1D1/A1D9 b0 и 22CD/22D5 b1 (R7=0,R6=32, DJNZ) даёт D000..EFFF (8192 адреса каждый) при входе в начало цикла; проверена точная кодировка и независимый целочисленный oracle 16384 адресов. Это не доказательство произвольного входа. Global unresolved remains 362.

## Toolchain / regression

GCC 14.2.0 host library Phase15+16 compiles with -Wall -Wextra -Werror -pedantic. `make -C phase16/project host BUILD=/tmp/phase16_combined` PASS. `make -C phase16/project target-probe BUILD=/tmp/phase16_combined` exit 2: SDCC unavailable; sdas8051 also absent, Debian repository DNS unresolved. No target size/map/ABI verification, no target linker output. No automatic hardware backend.

Phase15 complete regression ran again from clean output, 12 generated files matched historical SHA256. Phase16 command `python phase16/reproduce.py . /path/binaries_only.zip /empty/out` repeats all new tests; optional `--previous` repeats Phase15. See `out/reproduction_check.json`. No hardware or image output, no changes to historical Phase15. Full generated W1 address bitmaps remain owner-local; Git contains only analysis, compact tables and source.
