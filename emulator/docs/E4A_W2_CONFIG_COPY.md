# E4A-W2-CONFIG-COPY — native AB00 and original 96FA return

2026-12-03, #15 / PR16; parent 65d4c3c63072383c7d66ffcc1d64705f88cf4eae. Assigned coordinator-restored ATL, verified original owner-local baseline. No lifecycle action. Reviewed W07 GENERIC_POINTER_CONTRACT.md and POINTER_WITNESSES.md at57226ab: conditional dual-DPTR and original pointer witnesses (AB1C), no physical mapping assumption. Native AB08/SFR85 is **DPH1 write**, not the DPS selector; SFR86 is DPS. New opt-in startup mode5 (w2-copy) extends mode4 UART, ABI remains15 with additive capability discovery5, older library rejects mode5. Existing flat/nonflat profiles and mode4 unchanged. Exact AB08/8E ->85 and AB0A/8F ->84 with DPS0, AB0C/75 ->86=0, AB0F/05 increments86 from0 to1, AB13/15 decrements1 to0. Alternate pair selected only for AB11/E0 and AB12/A3. Mode5 traps invalid DPS or active DPS1 outside exact AB11/12/13 opcode sequence, or direct entry there with DPS0. Snapshot restore checks valid selector/PC, profile identity; Python rejects IRQ controller for mode5. No broad SFR permission, asynchronous preemption or silicon claim. UartBoot accepts explicitly opted-in mode5, retains existing TI behavior. Native CPU opcode unchanged outside additive profile. Exact source hashes preserved below.

Original config0 second block flags03: actual five AB00 calls with source/dest/count 3810->3E38/24,3810->3E50/24,3810->3E68/24,3828->4A80/32,3848->4AA0/32. 136 bytes copied by original instructions, exact ordered 272 MOVX reads/writes plus974B flag read. All five returns preserve EA, restore SP, DPS0, both pointers advance by count. Actual return PCs973F x3,975C,9769; original9769 RET->798B, SP71. No synthetic copy or manual PC/SP assignment. Data from separately delivered verified-image slice under candidate D3E2 address/count contract, not physical DMA proof. Config1 flags00 no copy, returns798B. Legacy mode4 remains AB08/SFR85 strict trap; mode5 without copy contract stops AB11/3810 strict XDATA. Separate exact snapshot restore mid-copy at DPS1. Initial mid-copy assertion failed because test stopped before reissuing denied read; corrected replay includes failed instruction and its trace, then passed all cases.

Native first matrix:8 reset-origin cases/8 exact terminal replays/4 mid-copy replays, both logical banks identical. Per bank: mode4 omit trap AB08 at28246, mode5 omit trap AB11 at28250, config0 copy returns798B at29296, config1 no-copy returns798B at28234. Exact JSON SHA256 4e7df84d812e262c35f8c0dd5a4df2c8dd6b77041651df7b9e4d68511d78ec57, matrix5133f5a17b60095a39b925c6b92892e87bd07c57cd1c95264da328f5064b6905, report blobdbd1667d00f3442666074a73cadbcf226c4b904e. Four targeted groups PASS, 24 synthetic register-bank/EA/count fixtures with actual selected-pointer order, mid-copy replay and wrong-state snapshot reject; wrong site/opcode/selector and invalid image/order checks. Full native build --test exit0:140 Python tests,598884 C step/trap checks across18 groups; old regression restored and new mode qualified within synthetic CPU/model scope. No whole new matrix repeat or sanitizer yet. Exact tested source blobs:
- core/cpu.c 6d300245382858b3064e2a5d4b92ff468353c00f
- core/cpu.h 84c206386b37b5d7cf4d2e3c1d5ae1662b8b1105
- core/session.c 8e33adfbd6e1043ca9f5e815ba6bbd087622c710
- runner.py f2acc28db5c18e34fee28eb23f1e26d524d80925
- tools/w2_boot_uart.py 0df4f5b38ffe12abc612293c3f1691b8ec2ff893
- tools/w2_config_copy.py aa77e315a5d3345feec11bd5fa337fd262c5cf2f
- tests/test_w2_config_copy.py 1a08fb6816575318a38b66071a9c6af9c9699469

    python3 -m emulator.tools.build --test
    python3 -m emulator.tools.w2_config_copy /owner-local/binaries_only.zip --out /owner-local/config-copy1.json

Next DE13/D65F/D1E3/C720 candidate further Flash transfer, exact count/destination and independent completion/freshness before consuming, 7160 subsequent setup, actual B575 still open. No native USB/SATA producer proof or physical qualification. No firmware, hardware, lifecycle, sibling or merge changes.


## Requalification
Second whole matrix byte-identical to first report, existing native C18 groups/598884 checks PASS with ASAN/UBSAN. No sanitizer run of Python native matrix or physical IRQ test.
