# Сводная карта доказательств и поправок

A: точный байт/переход или воспроизводимый локальный эффект; B: сильная интерпретация; C: гипотеза. Физических подтверждений нет. Адреса W1 — смещения декодированного блока; W2 CPU mapping только для baseline. Не переносить названия/битовые маски между разными режимами и чипами без доказательства.

| Подсистема | A — доказанный локальный эффект | B/C — граница | Источник |
|---|---|---|---|
| Кодек | W1 extents 1000/AE00 и 21000/2800; inner D5669434/570044AB; baseline no-op exact | actual ROM boot, physical SPI неизвестны | phase1, phase2 |
| W1/W2 | W1 clears D000–EFFF; W2 3000–4FEF; 10922/3988/28562 candidate instructions | отдельные execution contexts B; два физических ядра C | phase3, phase5/completion, phase6, phase9 |
| Callback W1 | list node 6 bytes; b0 93C3 / b1 1E0F; COPY pointers IRAM1A/1B | dynamic root coverage incomplete | phase3, phase5/completion |
| USB VBUS | W2 D903 reads 0002.bit4; B899, DCA2/DA0E preserve callback | physical polarity/actual cable event unknown | phase3, phase6 |
| USB PHY | 7280.bit5 and 7072 low bits; matching original logs & 13 JMS578 variants | IDDQ strong B, not HDD power | phase4 |
| GPIO | FA12/02/0A/0B/10 save to FCD0..4 and restore; F787→FA00+2*i | pad role/polarity unknown; copy mode separate | phase5 |
| SATA context | SFR96/97 selected, F787 from 96, E6 source of 96; A6 used in masks | index aperture and physical mapping unknown | phase3, phase5/completion, phase10, phase11 |
| FIS | W2 C27D/CC8E stage/snapshot; 6313=27 / compare 34 | FIS interpretation B; DMA and link completion C | phase7/8 |
| Contexts | 64×8 (32 primary + 32 shadow), state changes and promotion | not 64 NCQ depth; alternate slot availability not proved | phase7/8 |
| Tags | 7808/630C low5, 7806 selector; 8A2E/A6DA full tag and LUN compare | hardware NCQ tag association unknown | phase9 |
| Error | A178 status/error→sense, selected preservation D16B; 835E vs 5618 | all success routes/order and media persistence open | phase8/9 |
| FLUSH/FUA | D349 EA→C27D→B8D0 mask E1=40, timeout/error path | actual successful durable write vs USB status unknown; no FUA read found not proof of omission | phase9, W04 |
| Global reset | b0 59FC gate→9A62, FC38=0 FC02=2 FC3C=60 then loop; b1 1BBA→234D→1C12 | physical reset, watchdog and rail causal path C | phase10/11 |
| Mode2 | FC02=2→93A2/1DF0; FC02=FF; FCD8 mask gate b0 A189 and clear 9CBF | FCD8 retention and A6 physical meaning C; b1 0369 writes JM marker | phase11 |
| MFG/NVRAM | MFG 4020/4021 exact resource/CRC; 56x DLL response offsets 0F/14 | MFG != proven mask ROM; response != physical flash config | phase2/3 |

## Исторические формулировки, которые нельзя переносить буквально
- Phase1 `research/FINDINGS.md` says v1.19.17.6 RAR not unpacked. Superseded as blocker by phase2: a supplied ZIP of EXE/DLL/INI was obtained and analyzed. Do not edit historical record.
- W1 b1 graph phase3 2996 nodes/6155 bytes → phase5 final 3988/8221 of 10236 = 80.3146%. W1 b0 21896/44540 = 49.16%; W2 53829/57181 ≈94.12% candidate static span. Coverage is not source recovery, correctness, or percentage ready to flash. W1 bank extents include final checksum; code-span estimates exclude data/CRC per method. Do not compare unlike denominators or sum duplicate W2 copies.
- Phase7 record allocation did not recheck alternate busy; phase8 shows promotion, not proof of guaranteed free alternate slot. Keep as question, no new F ID.
- Phase10 b1 helper 234D was separately tested; phase11 confirms direct call at 1C0F from 1BBA path. Still no proof IRQ 0FB3 reaches it or that reset occurs physically.
- FCD8 is context-specific. b0 masks with A6, b1 srst constructs a mask, b1 separate 0369 writes 4D as part of 4A/4D pair. Do not globally rename register as port mask or preserve/clear it unconditionally.
- IDDQ and `pwr hst/dev` vendor messages do not prove physical rail control. No broad skip of GPIO, VBUS, reset or watchdog paths.
- All previous test counts include overlap and stubbed fragments. Never infer physical reliability, durable data or complete CPU emulation from synthetic cases.
