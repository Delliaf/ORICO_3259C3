# W01 — фаза 3: диагностические имена, callback, MFG и VBUS

2026-12-01; issue #1, PR #14, research/W01-mptool-deep; parent 547bf0124fdd5fb8ab8578b2b963fdf95a481b12. Baseline 105.1.0.7 SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Все адреса W1 — смещения декодированного блока при origin=0, не доказанные CPU-адреса. W2 — CPU, flash +10000/+30000. MFG — смещение code payload после 0x200. A — точные байты/локальное воспроизводимое исполнение; B — интерпретация; C — неизвестно. Никаких команд устройству, запуска vendor EXE/DLL или изменения прошивки. Исходные данные только owner-local.

## 1. Callback и расширение графа

A: Phase3 добавляет пары, для которых есть действительное построение указателя в XRAM и прямой вызов вставки в список (0:97D7, 1:1F59), а также указатели sentinel и ограниченный набор indexed slots. Затем повторяет поиск пар immediate IRAM на каждом новом участке. SFR A2/A3, B2/B3 учитываются отдельно: нельзя автоматически считать их глобальными IRAM-переменными или доказывать переход между любым writer и любым reader. Старые кандидаты сохранены как исторические; новые помечены отдельно. XRAM EC88=0C0E при 9F85 не принят как callback: есть запись двух байтов, но нет доказанного потребителя как указателя, а A086 читает EC88 как отдельный байт.

| Банк | Инструкции ранее → сейчас | Байты покрыты / payload | Новые roots | Новые direct edges | Explicit list registrations |
|---|---:|---:|---:|---:|---:|
|0|7358 → 10922|21896 / 44540 (49.16%)|27|4115|7|
|1|2809 → 2996|6155 / 10236 (60.13%)|7|215|3|

Все 34 новые roots декодируются без перекрытий; это не подтверждает их runtime reachability. Candidate list edges 11/7; IRAM pair edges 35/13; SFR-context candidate edges 90/38. Эти множества не складывать с прямыми рёбрами: пересечения возможны. Часть косвенных переходов всё ещё не имеет установленного реального значения.

A: b0 XRAM E7A2 initialized AB15 at A7E9, registered 7DC1; E7A8=ABD1 at A7F3, registered 7D3C; E7AF=ACC4 at A7FD, registered A59A; E7C2=AA8D at A9A5, registered A62A; EAE7=A861 at 94CC, registered A674. b1 D252=2755 at 15C2, registered 15D2; D23C=2736 at 215E, registered 216E. Sentinel E7D9/D25B => ADA0/2615 (RET), self-linked. Dispatcher 93C3/1E0F: pushes its own address, CLR EA, follows next BE16 at current+2, updates current IRAM 2C/2D or 3B/3C, SETB EA, reads BE16 callback at next+0, indirect JMP. Executed both original dispatcher fragments against 4 synthetic node combinations each; correct continuation, target, next pointer, EA. No real race/interrupt model. Dynamic registration b0 57DC..57EC computes EC8C+6*SFR96, b1 1419..1429 computes D211+6*SFR96, consistent with {fn,next,prev} 6-byte node. Actual allowed index range at every caller is not established.

A: path candidate E7A2→AB15→AB25, writer 7D5F MOV 4E,#46; 7D62 MOV 4F,#7D; indirect read 4E/4F -> 467D. Now 474E is reached by static CFG through 467D. LCALL 7CE6 consumes inline table at 4751..476F (9 entries, terminator/default; no instruction bytes in this range in candidate CFG). Cases: 00→4770;01→4791;02→4794;20→479B;21→47AE;40→47D0;60→47D6;83→47DC;84→4822; default→482C. Original helper 7CE6..7D0B tested all 256 A values; selected destination matched independent parser, SP restored. Remaining raw LCALL sites 0DB4/0E07/1093/1643/89D2 not recovered as code boundaries; do not infer commands' semantics or execution.

## 2. Заводские диагностические строки: доказательства, а не угадывание имён

A: b0 9CEA loads DPL=R7/DPH=R6 and reads MOVC A,@A+DPTR, writes SFR99, waits/clears bit99, inserts CR after LF; saves/restores EA via bit05. Consistent with gated serial output, not proof of actual wired UART. b1 analogous logger at 2114 (name candidate). `phase3_checks.py` extracts short strings with exact MOV R6,#hi; MOV R7,#lo; LCALL logger, marks decoded boundaries. 43/21 rows (includes repeated refs and strings without matched call). A direct reference and string do not prove execution.

| W1 bank0 string offset | Call argument start | Label (vendor literal) | Nearby exact effect |
|---|---|---|---|
|3D55|6D11|pwr hst off(init)|6D1D F200=01, 6D21 F201=06, F247=EF with SFR97=0; if FC03!=60 then SFR97=1 and F241=54; F69D=0|
|3D69|A103|s3 hst(dev) mode|F300=93, F3F4=0, conditional F3DC=81|
|3D7C|95C5|s1 hst(dev) mode|F100=93, F1F4=0, conditional F1DC=81|
|3DB8|AA22|pwr hst on|SFR97 saved, if FC03!=60 write 1, then write 0, restore; no MOVX writes in AA22..AA37 and helper 5887..5890 (except logger not executed in tests)|
|3DC5|A939|pwr hst off|SFR97 saved, write 0, if FC03!=60 write 1, restore|
|3DD3|AA38|pwr hst off(lisn)|raw match only, no established graph caller; SFR97 sequence similar to AA22|
|3DE7|9FD7|pwr dev on|if FC03!=60 SFR97=1, F041/F141 clear bit6; SFR97=0 F047/F147 clear bit7, restore|
|3DF4|none|pwr dev off|literal only, no matched immediate direct logger call|
|3F66|AAB9|pwr dev off(stbc)|logs twice then LJMP AA22; no direct rail operation proved|
|9735|6F08|i pwdn|if F2FC and F211 nonzero, OR table-derived mask into FBE0; else FCD9=80; context ISR|
|865B|84A0|GPIO-3/8|read FAA6/FAB3 and print values; nonzero goes to error message and infinite loop|
|866B|84CD|GPIO customer check failed!!|84D4 self loop|

GPIO routine candidate 844B: FB03=06, FB08=13, saves FA06/FA13, clears them, FC8A=32, checks FBFF&3==3; then checks FAA6/FAB3 zero. At success restores FA06/FA13. Bank1 labels 12AF/12BF refer to GPIO-3/8 and bonding check failed; exact matches 120D/1242. B: this looks like GPIO bonding/customer check and contains plausible GPIO mux/status registers. C: no proof which address/bit drives an HDD rail or direction/polarity; do not patch checks or assume GPIO numbers match package pins. Bank1 0D60/0D7A/0D94 messages `sata_port_main0/1/2: null` called 2565/25E9/2603 in wrappers that load SFR96=0/1/2 and use SFR A2/A3 as target. This is strong evidence for SATA-port context and explains why global callback matching over-approximates. b0 ISR 9012 reads F3F0/F0F0/F1F0 and sets SFR96=3/0/1 then calls 59D3; b0 6CB2..6D08 iterates SFR96 over 3 or 4 indices while touching same FDxx registers and changes SFR97 0/1. This supports indexed/banked register behavior; exact SFR hardware mechanism unknown. Preserve selector context in future analyses.

A: 9FD7 caller 6C7A, 730F, 9A90; AA22 caller 6C7D,7E0F,7E2D,9A93 plus tail jump AAC7; A939 caller 7317. 95A5 remains supplemental with no proven caller; F1 and F3 fragments were executed in 64 and 9 synthetic configurations, only logger 9CEA stubbed. Verified exact writes including F69D=19 and conditional F1DC/F3DC. No new constant writes to F0F4/F1F4/F2F4/F3F4 in expanded graph. B: original labels attach F1/F3 writes to host/device mode, NOT directly to HDD power. Always On needs separate actual HDD rail evidence; do not force all F*F4=1, suppress watchdog, bypass GPIO checks or modify recovery protocol.

## 3. W2 explicit VBUS signal handling (W05 handoff)

A: CPU C598/C5AC strings `vbus_debounce_1 !!!` / `vbus_debounce_0 !!!`. B8B4/B8C2 load their pointers, converge at B8C6 LCALL D6EF. D6EF walks CODE via MOVC and calls DCD9 per byte, so strings are actual referenced output, not merely data. W2 D903: MOV DPTR,#0002; MOVX A,@DPTR; JNB ACC.4,D90E; bit07=0 and carry=0 if bit4=1, else bit07=1 and carry=1. Tested all 256 synthetic values; exact carry/bit07, no XRAM writes. B899 reads XRAM7E27; if zero and D903 carry=1 invokes DD40/D735 and installs callback 68/69=D53F; if carry=0 logs debounce_1 (7E27=0) or debounce_0 (nonzero) and installs D2DB; if nonzero and carry=1 retains previous pointer. Tested 9 synthetic pairs, helpers DD40/D735/DDAE/D6EF stubbed, D903 original. D735 calls DDB8/DA38/D8C3 then sets 70F3 bit6; DDB8 clears XRAM0001 bit2 and jumps DB7B. DD40 clears bit15 and XRAM3422/3423. D2DB branches on bit15; D53F branches on bit10. These are precise W2 recovery entry points, not proof of rail power or full error ordering. W2 audit already has B899 as candidate callback from DB0C. Further W05 trace D2DB→BB21, D53F→DF21/D5DA, D735→DDB8/DA38/D8C3, and physical input/rail proof in W06. Do not equate 0002 bit4 with polarity of physical VBUS pin; log labels name paths, not a complete hardware specification.

## 4. MFG code comparison and architecture

A: verify prior MFG resource hashes/CRC, compare exact instruction-aligned runs >=16 bytes across vector-seeded W2 (2994 instructions) and MFG4020/4021 (370 each); expanded W1 graphs as above. Matching only aligned already-decoded instructions, no wildcard matching or imputation. 7 runs per W2/MFG, 195 bytes summed (not unique coverage), longest 60 bytes; no qualifying W1/MFG4021 runs. Examples W2 B006 ↔ MFG4021 2FB7 (60 bytes, XRAM7CFF mask and 34AE/34AF writes); A963↔3198 (32 bytes, serial/timer/SFR setup); 6E5D↔1D99 (29 bytes, IRQ prologue and read XRAM5004..5006); D567↔39A1 (20 bytes, 35B6=1, 0042 OR80, 35B4=FF); CE9C↔3740 (20 bytes). MFG4020 vs 4021: 13 segments, longest 63. W1 b0 vs b1: 33 segments longest 69. W2 vs W1b0: one run 66 bytes, shared compiler helper (not proof same core). B: factory MFG more directly shares W2 code/data layout than W1 in this conservative sample. No conclusion that MFG is Mask ROM or has same complete semantics. Physical mapping, active bank and number of cores remain C. No donor patch or compatibility assertion.

## 5. Validation and open work

Python 3.13.5; reproduce commands in HANDOFF. 8/8 tests passed (602 bounded synthetic input cases: 256 switch + 8 list dispatch + 256 VBUS read + 9 VBUS callback + 64 F1 + 9 F3, plus label and graph assertions). Initial test caught a missing trailing space in GPIO label expectation; corrected expectation, not source. Test VM separates SFR/IRAM, models only used standard 8051 ops, no hardware state, no timing, no interrupts or bus transactions. No firmware changes. New analysis files only; original decoder and prior phase remain untouched. Local generated pseudocode/ASM/complete graph not committed; regenerate from owner inputs. Pseudocode is low-level IR and selected manually translated fragments, not buildable C. No new F IDs. Next: W1 95A5 caller and SFR contexts, remaining inline tables, physical GPIO/rail identification; W2 VBUS recovery and cross-core communication; W06 isolated physical tests; full NVRAM/ROM/DLL path remains open. Always On not completed.
