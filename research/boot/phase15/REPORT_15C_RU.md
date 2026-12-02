# Phase 15C — исходные модули C, ABI, контроль упаковки

Baseline 105.1.0.7 SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`. PR #14, родитель 15B `37153483debe4d7005be33f8eeceb7482257aa13`. Только офлайн, без аппаратных операций, без выпуска образа. Цель: перенос функций на независимый C/ASM, машинный C остаётся эталоном.

## ABI и заголовки

W2 59F7/5A10: R3 тип, R2:R1 адрес; 00 IRAM, 01 XDATA, FE — MOVX через @Ri (старшая часть адреса неизвестна), остальные типы при чтении CODE, при записи нет обращения. При записи A — значение, DPTR — смещение; XDATA сложение 16 бит, IRAM/FE по младшему байту. Это вывод о двух конкретных функциях, не идентификация оригинального компилятора. 4096 проверок плана доступа против исполнения оригинальных инструкций в машинном C; FE остаётся диагностической остановкой, не искусственным успешным доступом.

`abi_contract.csv`: наблюдаемые точки входа, входы, эффекты и ограничения; общее соглашение о сохранении регистров, стек в асинхронном контексте, аппаратная банковая адресация, ISR/ROM ABI остаются недоказанными. `project/include/jmicron_platform.h`: стандартные SFR, нейтральные имена расширений, доказанные логические адреса и поля, структура 8-байтовой записи W2 с проверкой размера/смещения. `jm_access.h` разделяет host bus callbacks и compile-only SDCC backend. Физические значения регистров и битов не выводятся из одного адреса. `jmicron_sfr_sdcc.h` — декларации для целевой проверки, не доказательство реального отображения.

## Независимый C

`jm_models.c`: четыре самостоятельных функции (W1 pad update A480, FCD8 mask clear 9CBF; W2 init B10B, allocation fragment 6DBB..6E54), а также две чистые функции плана generic-pointer. Проверяется точный порядок чтения/записи, readback, 8-битная арифметика, IRAM projection. Альтернативный слот не перепроверяется на занятость, потому что оригинальный фрагмент этого не делает; инвариант ещё не доказан. Ошибки callback не превращаются в GOOD; уже совершённые записи не откатываются. Эти функции не ABI drop-in и не полная реализация подсистем.

Host GCC 14.2.0: 10497 positive cases (1024 pad, 1280 mask, 1 init, 2048 allocation, 2048 altered readback, 4096 pointer plan), 22 negative cases. VM/reference uses synthetic bus, no silicon/timing/durability equivalence. `make host` PASS. `make target-probe` stopped with exit 2: SDCC unavailable; network apt/curl unavailable. SDCC MCS51 and sdas8051 not installed, no target code size/map/ABI verification. Package candidates and checksums from Debian listed in project README; installation not attempted on owner system. Prepared isolated C/ASM probe and make targets; no module link into firmware.

## No-op assembly verifier

`verify_assembly.py` re-encodes both W1 from phase13 text, recomputes 2 internal CRCs, applies scrambling; W2 from phase15B text replaces matching span in both bank copies in memory. All 10 external CRCs independently recomputed with bitwise polynomial and exact reflected input ordering; first implementation with non-reflected bytes was rejected by baseline and corrected. Full 524288 bytes match pinned baseline, including both configs, tails, device-specific parameters. Five negative cases reject altered baseline, invalid inner CRC, changed W1 even with valid CRC, changed W2, truncated W2. Output only JSON; no binary generated. This is a regression of original-only assembly and packing, NOT native linker or full C/ASM build. Original unknown bytes are preserved, not reimplemented.

Run `python phase15/reproduce.py . /path/binaries_only.zip /empty/out` for all 15A/B/C host regressions. Target toolchain probe separately as documented. Full machine representations and large domain tables owner-local only. W04/W05/W06/W08 gates remain. No claims of physical operation or changed firmware.
