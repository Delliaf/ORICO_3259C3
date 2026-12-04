# W01 — фаза 2: архитектура, диспетчеры, регистры, FW Update Tool

Дата 2026-12-01. Issue #1, PR #14, существующая ветка research/W01-mptool-deep. Родитель до начала: 5e1702fc9f35f3be493f3bc24366a643d1872d34. Baseline 105.1.0.7 SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Предыдущий декодер и CRC независимо подтверждены владельцем; не перерабатывались. Только статический анализ. A = наблюдение/локально воспроизводимая проверка; B = интерпретация; C = неизвестно. Ни один адрес W1 ниже не объявляется доказанным физическим CPU-адресом: это смещение в декодированном блоке, при гипотезе origin 0. VA DLL — x86, не адреса 8051.

## 1. Адресное пространство и запуск

A: W1 bank0 flash 0x01000, extent AE00, reset LJMP A1B8; bank1 flash 0x21000, extent 2800, reset LJMP 22B2. Векторы-кандидаты 0,3,13 hex. W1 b0 вектор 03 -> 6E58, 13 -> 9012; b1 03 -> 230F, 13 -> 1CBF. Обработчики сохраняют регистры и используют RETI. W2 имеет собственные векторы и известное отображение CPU +0x10000/+0x30000 из аудита. W1 reset в обоих банках очищает IRAM 0x01..0xFF и XRAM D000..EFFF (32*256); устанавливает SP 5F/4B. W2 использует иные рабочие области (34xx,7xxx); в W2 отсутствуют буквальные MOV DPTR #F0F4/F1F4/F2F4/F3F4/FC3D/FC02/D000. Отсутствие сигнатуры не доказывает отсутствие косвенных обращений.

B: локальное origin 0 даёт согласованные переходы, но два самостоятельных reset-вектора W1/W2 исключают простое одновременное наложение этих блоков в единственном плоском пространстве без дополнительного механизма. Отдельные ядра, overlay, ROM loader или последовательное исполнение — альтернативные гипотезы. Не установлены реальная карта, выбор физического банка, число ядер, ROM→W1/W2 переходы.

A: FC02 — селектор режима (не доказанный селектор SPI-банка). b0 A6A2 вызывает A7CA и 0006, A6A8 MOV DPTR,#FC02, A6AB read, 0->8A40, 1->9A62, 2->93A2, иначе AD4D. b1 2282 вызывает 269A и 0006, 2292 read/log, 229A read, 0->19B3, 1->1BBA, 2->1DF0, иначе 2779. b0 6233 FC3D=87, 6239 FC02=FF; b1 2727 FC02=FF. b0 AAD1 и b1 2354 FC02=02. Значения режима не сопоставлены с физической работой/ROM. SFR-кандидаты: b0 A7CA настраивает 89 (AND 0F/OR 20), 8D (EA/EC по FC03), 98=50, 87=80, SETB bit 8E. Стандартные 8051 timer/serial-кандидаты, не доказанный watchdog.

## 2. Граф и декомпиляция

Новый w1_flow.py использует уже существующий tools/audit.py как декодер. Отдельно прямой обход от векторов и расширенный фиксированный набор подтверждённых границ/кандидатных указателей. Состояние DPTR/A отслеживается на ограниченном наборе инструкций, при неизвестных операциях и возврате из вызова сбрасывается. Слияние сохраняет только одинаковые константы. Не модель прерываний, аппаратуры или банков SFR. Указатели не гарантируют исполнение; функции могут пересекаться или быть частями функций. Нулевые серии — эвристика остановки. Статические CFG-кандидаты, не покрытие тестами.

| Метрика | b0 | b1 |
|---|---:|---:|
| Прямые инструкции / байты | 2435 / 4762 | 1592 / 3203 |
| Расширенные инструкции / байты | 7358 / 14702 | 2809 / 5766 |
| Байты от payload (без inner CRC) | 33.01% | 56.33% |
| Кандидатные entry points | 316 | 107 |
| Рёбра (включая fallthrough) | 8520 | 3300 |
| Кандидатные косвенные рёбра | 100 | 45 |
| Неразрешённые JMP @A+DPTR | 12 | 5 |
| MOVX / с известным адресом | 1376 / 1156 | 465 / 405 |
| SFR/bit-операнды (вхождения) | 941 | 358 |

A: b0 93C3..93EB и b1 1E0F..1E37 — косвенный диспетчер. b0 A5D4 устанавливает IRAM 2C/2D=E7D9, XRAM E7D9 содержит ADA0 (RET), +2 и +4 self-pointer; b1 2475 устанавливает IRAM 3B/3C=D25B, callback 2615, self-pointer. b0 dispatcher pushes continuation, CLR EA bit AF, читает next BE16 at current+2, обновляет current, SETB EA, читает callback BE16, CLR A, JMP @A+DPTR. b0 97D7 использует next/prev поля. B: intrusive doubly linked callback list, offsets {0:fn,+2:next,+4:prev}. Псевдокод вручную в selected_pseudo.c. Не доказано, что все узлы обработаны или все interrupt races учтены.

A: b0 7CB5 снимает return address, 4 вызова 7CCC читают MOVC данные после LCALL, продолжение после четырёх байт. Два реальных найденных inline-constant-return edges. b0 7CE6 — inline switch: записи BE16 target + key8, zero target + default BE16; сырые сигнатуры LCALL 0DB4,0E07,1093,1643,474E,89D2, пока не входят в доказанный CFG. Parser проверен синтетически, фактических добавленных inline-switch edges пока 0. Не выдавать raw hits за исполняемые вызовы. Пары immediate stores IRAM -> DPTR dispatcher образуют 145 кандидатных рёбер, не точный граф выполнения.

## 3. MMIO и Always On

A: точные MOVX-записи при origin-0 гипотезе (смещения самой инструкции MOVX).

| Банк | Смещение | XRAM/MMIO-кандидат | Значение | Контекст |
|---|---|---|---|---|
|0|A1BD|F0F4|01|reset|
|0|A1C0|F1F4|01|reset|
|0|A1C7|F2F4|00|reset|
|0|A1CA|F3F4|00|reset|
|0|5AA2|F3F4|01|условный путь от вектора, FDFC/SFR96|
|0|95D6|F1F4|00|supplemental candidate|
|0|A114|F3F4|00|supplemental callback|
|0|6233,8AAD|FC3D|87|mode2/ветка с циклом|
|1|22B7|FC3D|CF|reset|
|1|22BD,22C0,22C3,22C6|F0F4,F1F4,F2F4,F3F4|01|reset|

A: b0 6D41 пишет EC1A=AD44, 6D4B IRAM4C/4D=EC1A, LCALL 97D7; 6D54 устанавливает IRAM3F/40=AC0F. AD44 loads callback 3F/40, AD4B indirect jump. AC0F checks F69D, clears it and sets callback A0FB. A0FB checks F69D again, if nonzero disables interrupts, logs, A10F F300=93; A114 F3F4=00; reads F311, if nonzero A120 F3DC=81; 598F sets EA and F69D=19; callback becomes 7DC5. b0 95A5 analogous F1F4=00 with F2FC/F211/F3FC/F311 checks, F100=93 and F1DC=81 conditional. 95A5 has no proven functional caller. This is a path candidate, not proof it executes in normal operating mode.

B: four F0xx..F3xx blocks and repeated lanes suggest link/PHY/controller logic; related single-bay JMS561/JMS561B also contain same literal F0F4/F1F4/F2F4/F3F4/FC02/FC3D counts. Do not equate 4 blocks with 2 HDD rails. C: VBUS pin to MMIO, rail control polarity, GPIO direction/latch, watchdog, SATA PHY mapping, shared reset domains, power-off paths not yet established. No safe patch. Always On acceptance: software reset/timeout/idle/USB removal must preserve healthy rail while supply exists; protect thermal/overcurrent/hardware safety; failed port truthful failure and manual intervention if required. W05/W06 physical isolation/rail measurements remain prerequisite. Never blanket-disable reset or protective code.

## 4. FwUpdateTool 1.19.17.6 and NVRAM

A: supplied ZIP SHA256 000d8bc3d8299a3a9569e6b1f25a16d632494646680819492ece6e09d3227c4b; new DLL 667b4c24788f397b354bfc6b51dd78a65b39033f3003392962cbdf9e4f3f40d3, EXE 1b35ac4362b83debc7892702ca3183264811248a04d774d21c0680de7e51bfd6. PE32, 173 named exports; JM_GetSDKVersion VA 10002360 returns string v1.0.0.58. GUI uses dynamic loader imports; matching names present; full binding/call graph not completed. Only objdump static, binaries never run. JM_GetRunningCodeMode 1000F410 -> 1000C5E0, normalized host modes, not physical bank ID. JM_IsJMS56xSeries 10006070 chip helper 10022540, enum values 2..5 incl 565. JM_FWUpdateProgramming 10014440, EX 10014650, NoCustomizedSetting 100148A0. The 56x path uses 10011640; some variants call 1000FFA0 to process config (4 KiB buffer), JM_56xPreserveCustomizedSettingEx 100068F0 -> 10002620. Full transfer, error, activation paths remain to trace. Names are evidence of interfaces, not guarantees of behavior. No firmware/diagnostic commands issued.

Critical negative result: generic JM_GetStandbyTimerfromNVRAM 10016E30 calls 10005430 (address table at 100054E0), 10005500 (size table at 10005584). Chip IDs 2..5 select invalid base -1 and zero size. Generic JM_GetStandbyTimerfromFlash 100172F0 explicitly rejects JMS56x. Thus the generic EEPROM table is NOT established for ORICO. Generic offsets: VID/PID +00/+02 LE16, string descriptors +0C/+30/+54 length, +0E/+32/+56 data; F2 bit3 enabled, F4..F7 BE32 timer, F3 bit0 attachment flag. These are buffer offsets for generic chip branch only, not SPI address in ORICO.

A: actual 56x-specific getter JM_Get56xStandbyTimerbySCSICmd VA 100173F0 -> 10016680. It rejects running mode 0/1/3, fetches 0x30 bytes via 10004870, checks buffer+0F bit0, if clear returns timer 0, otherwise reads BE32 at buffer+14..17 and signed-divides by 10. Update API JM_Update56xStandbyTimer 10006950 ->10004AC0 ->10004900 and 100049F0 (fallback if first fails); first helper multiplies input by 10 and builds timer parameter buffer. This is a logical spindle standby feature by API name, not proven HDD rail control. No units inferred beyond scale factor, no flash mapping inferred. 56x preserve-config routine 1000FFA0 loads 0x1000 block; bit0/1 extraction at VA 100100AA from a stack buffer, requires independent stack tracking before naming. Full EEPROM map remains open. See vendor_fields.csv.

## 5. Factory MFG and Mask ROM

A: new DLL resource type MFG ID 0x89, RVA 0x173AF0, file offset 0xF94F0, size 65536, SHA256 33a478ea6ad78416aac59aa00dd3a9ac2ba18744066c7e477b5d6d2a7f65b25f; equals earlier updater JMS565_ROM1_MFG. Resource-loader VA 10002CA0, selector 0xF chooses MFG ID 89 at 10002D75, FindResource/Size/Load/Lock, bounded copy 10002DC9. Loader selector != chip enum. Old MPTool MFG 4020 at file offset 0x1CC250, SHA256 9c91e0e7f3185b0d592da5b72bcfa18c99b873b5d8f3dcc495a80140d5c47935. Both 64 KiB, header build at +0x19, trailer JMMFGEND at FFF0, outer CRC BE32 at FFFC validated using existing audit polynomial. 4020 CRC 03A171D1, reset LJMP 3F2F; 4021 CRC 6DF93378, reset LJMP 3F37. Executable candidate origin image+0x200, reset routine MOV SP,#6F; LJMP 2E59 for 4021. Both direct vector traversal 370 instructions/759 bytes and 1 unresolved computed jump; NOT full decompilation. XRAM 35xx/7xxx resemble W2. B: separately loaded factory executable with header/trailer, useful comparison target, not proof internal Mask ROM content.

C: no verified Mask ROM image, no proven ROM dump method, no proof MFG executes from ROM. Named exports JM_GetRegister/JM_GetRunningCodeMode/JM_AllFlashBackup are static leads only; no command generation or actual requests. Next map MFG loader call sites and shared helper signatures vs W2; trace device-side command handling against ROM boundary evidence. Do not guess boot mapping or use factory commands on live enclosure.

## 6. Comparative analysis

A: related donor JMS565 105.03.01.02 ChipFlashDump SHA256 c65feffa30f9697ae383ecbd4b90514c53f1f8ec8ed2de380abddfff2718d623. Active observed pages have last 0x400 bytes zero. For first seven W1 pages, observed prefix 0xC00 matches baseline page shifted +0x400 for 20998/21504 bytes (97.6469%). First page 2983/3072; alternative raw shifts 0/0x800/0xC00 only 14/13/9. Applying existing XOR keystream at shifted position reduces entropy first page 7.94618->6.56821 bits/byte. W2 first page same offset hypothesis 2201/3072. B: acquisition likely lost first 1 KiB of each active page; recovered only observed spans. Missing 1 KiB each page remains unknown, no full donor CRC. Do not splice older baseline into missing bytes or flash donor. No validated newer bug fix yet.

Three related CRC-valid donor versions (six banks, duplicated bank contents) have reset targets A414/B720/ACBE; same literal DPTR counts F0F4=1,F1F4=1,F2F4=1,F3F4=3,FC02=3,FC3D=2. This suggests shared hardware family even among single-bay devices, not exact compatibility. Other firmware formats (551/567/578 etc.) not reinterpreted as compatible. Previous phase comparison preserved.

## 7. Validation, reproducibility, boundaries

Python 3.13.5, GNU objdump 2.44. test_phase2.py: 7/7 local tests passed (synthetic constant propagation, clobber, inline constant and switch, incomplete page shift; real output checks on register sites and vendor checks). No new firmware image, no hardware I/O, no proprietary binaries/listings committed. Local archive includes generated CFG/IR, XRAM and SFR maps, curated pseudo-C, selective vendor disassembly/metadata; pseudo-C is not buildable or source-equivalent. Local tool needs prior audit.py and full decoder; source included in archive, repo uses tools/audit.py and research/boot/window1_codec.py (codec transform and verify_inner). Need independently verify newly inferred dispatch/CFG/NVRAM semantics. Full reconstruction, exhaustive power-off paths, hardware register map and verified donor fixes NOT complete. No new F IDs. Next actionable step: W05/W01 trace callbacks and GPIO/power control from W1 to W2/MFG, W06 document hardware, then W08 consider narrowly scoped changes only after review and isolated validation.
