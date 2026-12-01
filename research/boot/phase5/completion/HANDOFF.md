# W01 phase5 — completion HANDOFF

Existing PR #14 branch research/W01-mptool-deep, parent d4dbe01207b23e7ae37a39f5927d0fab0ebb419b. Baseline SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. This supplements original phase5; retain all evidence. Read REPORT_PHASE5_COMPLETE_RU.md and selected_pseudo.c. W1 addresses are decoded offsets, not proved physical mapping. No hardware commands, firmware changes, new F IDs or release.

Run from full archive root (Python 3.13.5):
```
PYTHONPATH=phase5:phase4:phase3:phase2:research/tools python phase5/completion/complete_gpio.py /path/binaries_only.zip phase2/audit.py phase5/completion/out
```
Repository root: `PYTHONPATH=research/boot/phase5:research/boot/phase4:research/boot/phase3:research/boot/phase2:research/boot`, script research/boot/phase5/completion/complete_gpio.py, decoder tools/audit.py; output owner-local. Expected bank1 3988 candidate instructions, 8221/10236 bytes, 22 unique resolved access sites, 8/8 tests. Raw/local full new CFG files and decoded proprietary bytes remain outside Git. Tests original fragments with explicit stubs; no hardware model. Initial VM failure preserved locally. Compare generated CSV/JSON; test durations may differ.

Handoff: F787 producer b0 SFR96, b1 candidate chain 2171→20DB→0E99→164E→0BC3 with F787 write at 1F26 (source 96) and read 0A66→96; b1 2755 IRAM1A/1B state dispatch; 1C14 and 1D0E validated. E6 direct byte read-only in analyzed sample, do not confuse bit address E6 (ACC.6); exact hardware meaning unknown. F19F read/0A write, F211/F311 read-only in literal/constant sample; computed access and MMIO producer not established. W05 use A480 and 7DC5 as trace points; W06 validate board power switch enable and reset default without production media, only with approval. Next stage: resolve SFR aliases/ROM mapping, trace W2→W1 power/IRQ interactions, recover actual pad mapping; no force-pad patch or watchdog bypass. Full Always On not demonstrated.
