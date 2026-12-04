# W01 Phase 19 — ограничения IRAM/stack, таблицы W2 и адаптер ABI

PR #14, ветка research/W01-mptool-deep, parent 4deeee60e2903803fc81471d4d530b720e929251, base db5264c15f0b27717d10fb68461862c2f5b2a668. Baseline 105.1.0.7 SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Оригинальные два дампа и W2 b0/b1 совпадают. Main AGENTS.md и WORKSTREAMS.md прочитаны. PR21 2d52a8a358b285b3ab11bc1b98b138f23e17a5ec (EXTENDED); PR16 0bc0357f7298498a301182a243bb8120c870236b (E3B_FILE_ATA) прочитаны; их реализации не менялись и в этом эксперименте не исполнялись. W04/W05 ownership unchanged. No raw image or device operation.

## A. Условные адреса косвенных записей IRAM W2

Повторно классифицированы 29 363 инструкции с проверкой исходного SHA и совпадения двух W2. CPU адреса, flash b0 +10000 / b1 +30000. Пять sites: 4C5D/4C5F (XCH A,@R0, после вычисления 4A+IRAM35), B3C4 (MOV @R0,A), CF41 (загрузочная очистка), 5A27 (универсальная запись kind00). Входы 4C48 и B3BC (A=0) дают по три адреса 4A..4C; исходные 4C49/B3BC записывают IRAM35=0, в конце CJNE #03. Установлено отсутствие прямых входящих переходов в середину этих трех циклов из других классифицированных областей; косвенные входы/IRQ не исключены. 1024+1024 теста (4 PSW bank x 256 values) подтвердили адреса, значения и сохранение IRAM39. CF3E MOV R0,#FF; CF40 CLR A; CF41 MOV @R0,A; CF42 DJNZ R0,CF41. В bank0 очищает 01..FF и выходит к CF44; при bank1/2/3 достигает собственного R0 (08/10/18), обнуляет его, DJNZ меняет 00 на FF и возвращается. Проверен один полный проход и возврат при self-alias в каждом ненулевом банке. Это условная зависимость от PSW, не доказанная ошибка устройства. IRAM39 обнуляется во всех проверенных проходах. 5A27 может записать FE в IRAM39 при kind00, R1+DPL=39 (1024 случая для 4 банков и всех low addresses). Однако три прямых вызова 5A10 в Phase18 имеют локальный источник kind01. Не доказана глобальная недостижимость FE.

## A/B. Stack/IRQ

В 29363 classified instructions единственная обнаруженная явная запись SP (direct byte 81) — CF52 MOV SP,#6F; 1760 LCALL, 49 PUSH, 55 POP, 8 RETI. Отклонение числа PUSH/POP само по себе не ошибка: inline helpers потребляют return PC. Векторы 0003->976A, 0013->7391, 003B->6E5D: пять PUSH E0,F0,83,82,D0 и MOV PSW,#08. 0043->8721: четыре PUSH E0,83,82,D0, не переключает PSW непосредственно после пролога. При стандартной 8051 модели IRQ кладёт два байта PC: минимальные расходы 7 и 6 байт соответственно до вложенных вызовов. После SP=6F доступны 144 push-байта до FF, 145-й оборачивает SP; при условии отсутствия wrap и SP не ниже 6F стек не касается IRAM39. Это НЕ оценка worst-case stack: входы из ROM, асинхронность, цепочки call/return и IRQ nesting ещё не доказаны. Не переносить default SDCC map поверх IRAM оригинала. 

## A. Девять ограниченных таблиц W2

0C86(8),0FB1(9),1BC6(8),43AF(13),5DCE(11),7742(13),8013(12),81C8(9),954D(12). Всего 95 LJMP stubs, границы проверены по исходным инструкциям и предшествующим CJNE #N. Для каждой таблицы все 256 нормализованных A и четыре register banks: 9216 сценариев, selector0, default для index>=N. Проверен переход до stub/default без исполнения target. Использован owner-local Phase15 generated machine C reference с синтетическим XDATA, не физический контроллер. Общий прогон alias_dispatch.py: 12292 сценария, 115922 шага. Остальные W2 косвенные JMP 5A78/5AAD/5AD3/5AEB; ранее наблюдались inline constant/switch/dispatcher (Phase18), в этой фазе не доказаны все динамические цели. W1 25 indirect, 362 unknown MOVX unchanged.

## A. Native C/ASM arithmetic adapter

Исходники offset.c и offset_thunk.asm отдельно от оригинала. ATL SDCC 4.5.0 #15242 model-small, sdas8051; команды:
```
sdcc -mmcs51 --model-small --std-c11 -c offset.c -o offset.rel
sdas8051 -plosgff offset_thunk.rel offset_thunk.asm
sdcc -mmcs51 --model-small --code-loc 0 --code-size 0x1000 --iram-size 0x100 -o probe.ihx offset.rel offset_thunk.rel
```
Свежий compile/link exit 0, map _jm_offset=A8, _main=C2, _jm_offset_thunk=C4, _bp=08, synthetic stack starts 09. Native fixture span 243 B, 238 initialized bytes, Intel HEX SHA256 a3bcd7c2ec4da9fb2e32ccecf22d2affa4149b56f66358d0fff27bcb53238c5d. После компиляции shared disposable ATL stopped; uCsim NOT RUN, Ghidra new analysis NOT RUN. Сохраненный текст Intel HEX из фактического compile output повторно проверен checksum каждого record; локальная независимая ограниченная byte model исполнила машинные инструкции. 16384 scenarios (4 banks, 256 bases, 4 offsets, 4 initial SP including F4), 606208 compiled steps, 147456 original prefix steps 5A10..5A1E. Результат DPTR идентичен оригинальному вычислению modulo 65536, ACC/B/PSW и все IRAM вне scratch stack сохранены, SP после RET = entry SP-2. Дополнительный максимум 11 байт после входного SP (включает 8 wrapper PUSH + 2 nested LCALL + 1 _bp PUSH); F4 условная верхняя граница входного SP при данных инструкциях и без IRQ. Не считать безопасным для реальной прошивки: _bp 08 временно перекрывает bank1 R0, C caller save assumptions относятся только к зафиксированному SDCC output, EA=0/selector0 preconditions, no physical mapping. Original helper R0/flags differ; this is pure address arithmetic adapter, not complete 5A10 drop-in replacement. No MOVX or device I/O by fixture entry.

Reproduce from owner-local Phase17/18 extraction:
```
python phase19/alias_dispatch.py . /owner-local/binaries_only.zip /new/out
python phase19/verify_thunk.py . /owner-local/binaries_only.zip /new/out/thunk_tests.json
```
Second command fresh build if SDCC installed; local replay option --fixture /owner-local/probe.ihx accepts only recorded SHA. Actual test this turn used replay (after ATL stop); generated IHX never committed. New independent uCsim/strict emulator/Ghidra replay and real stack/linker reservation needed before integration. No change to firmware bytes, no release, no merge. Rollback by reverting research commit.
