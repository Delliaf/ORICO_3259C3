# Phase 15B — Window 2: раскрытие графа и эталонная сборка

Исходный образ 105.1.0.7 SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`. PR #14, предыдущий коммит 15A `b9fd4f85f62769db645f6c28c8295a7b9053a2b6`. Только офлайн, без аппаратного I/O и образов для прошивки.

1. Заново получен существующий кандидатный граф W2 из проверенного дампа, 28562 instructions. Два пропущенных ограниченных jump table: CPU 8013 (проверка нормализованного индекса 8001), 954D (953B), оба сравнение с 0C, JNC default, вычисление index*3, 12 LJMP stubs каждый. Сканирование назначения callback-пар 54/55,58/59,5C/5D,60/61,68/69,6C/6D с известными потребителями 5AE6 добавляет четыре новых целевых входа. Прямые цели и новые seed points протоколируются отдельно. Кандидатный граф 28953 инструкции, 54580 байт, +391/+751, ноль перекрытий. Из фактического диапазона 0..DF64 = 57189 байт, 95.44%. Старый знаменатель 57181 не используется; физический CODE map не доказан. 2609 байт вне графа в 55 диапазонах, сохранены .db, не объявлены данными или кодом без доказательств. Обе копии W2 до FFFB включительно идентичны; внешний footer вне реконструкции.
2. Все 28953 мнемоники повторно закодированы phase13 Assembler; полный span из текста и .db совпал побайтно. C reference generated with phase14 emit and separate dual DPTR accessor, model of backing pairs 82/83,84/85 and selector86 based on phase7 AB00/AB1C. 28951 executable cases; 2 explicit trap cases (5A07 MOVX A,@R1, 5A30 MOVX @R0,A or vice versa per decoder; see w2_summary and generated listing), because high address aperture not proved. Invalid selector (>1), unmapped PC, unknown bus remain explicit failures. Model host-only. ISR RETI boundary and no implicit device access; no exact timing, peripheral side effect, or ROM equivalence.
3. GCC 14.2 host build -Wall -Wextra -Werror -pedantic. Differential ordered XDATA reads/writes against original opcode VM: B10B (1), AB00/AB1C (512 each), 6DBB (2048), C27D/CC8E (2048 each), 8013/954D table index checks (256 each against independently computed stubs/default). 7681 cases, 1958894 lifted C steps, 4 negative boundaries. Selected direct/SFR values also compared in copy and staging fragments. The Python VM and host lift share synthetic bus assumptions; no universal equivalence claim. Zero device I/O. Six generated files byte-identical on repeat.

Reproduce from archive root with Python and GCC:
```
python phase15/w2_reference.py . /path/binaries_only.zip /empty/out
python phase15/test_w2.py . /path/binaries_only.zip /empty/out
```

Full C and ASM containing original instruction/data representation kept owner-local. Git contains only generators, tests, compact tables and report. Next: classify residual 2609 bytes with provenance, infer @Ri aperture via actual ROM/board documentation, move independent C subsystems toward native compiler and ABI proof. W04/W05/W06/W08 validation gates remain.
