# E4A — Original W2 event gate, XDATA handoff and status-driven reconnect callback chain

2026-12-04; existing EMU branch `research/emulator`, PR16 / issue15 and coordination issue17. Parent checkpoint `3fcd1e8d4da4daad0c1bfa87b4e370147840bf2d`. This is a new bounded exact-original native execution surface. All original vendor dumps remain owner-private and read-only; **no firmware edit, hardware command, physical flashing or export**. Qualifies instruction-level software behavior only, not hardware readiness.

## New substantive original path

Earlier E4A proved six isolated writer suffixes installing 68/69=D2DB and the downstream dispatcher/BB21/nested DF58 chain. New source `emulator/tools/w2_gateway_native.py` (Git blob 1eba3b839709be5b089740a47b0e237f4248bd9d; SHA256 8fe877a6e0458f2ddc00588088e34b1ef2226edee16fa4a8d9b86fc6c6292c70) widens the **producer** and **conditional transition** using original W2 CODE without installing callback pointers or clearing bits via fixture at those internal transition sites.

Read-only original code inspection revealed adjacent `MOV direct,#imm` at DAE5/DAE8 writing IRAM68/69=C746, preceded in the *same original DADF function* by DAE4 `MOVX` writing byte5A to XDATA7E20. Original C746 reads 7E20 at C749, branches on IRAM bit address72 at C75A, and if clear writes 68/69=D2DB at C75D/C760. No ad hoc host-provided 7E20=5A in the DADF scenarios: original DAE4 produced it in the same live CPU + strictly modeled XDATA state.

An upstream **original machine-code gate** at PC7702 is `JNB 72,+3`; when software bit72 is set, fallthrough at7705 is `LJMP DADF`. Importantly that *same set bit72 initially prevents* C746 from installing D2DB. Therefore executing original 7702→DADF alone does **not** justify claiming a genuine reconnect. The new stage explores the authentic 70A1 branch reached by the original C746 when bit72 is set. Under explicitly supplied model XDATA000F status1, **original** reads at712F and7147, writes at714D and executes `CLR 72` at714E, changing IRAM2E bit2 from1 to0. Later explicitly selected original 7CCF dispatcher turn executes C746 again. It now writes D2DB, and retained CPU/IRAM/SFR/XDATA then executes original D2DB→BB21→6A76 (optional original DE40→DF58 nested RET). For XDATA000F status0, original 70A1 reads it a third time at7158, does **not** clear software bit72, and a second C746 call again leaves callback68/69=C746. The difference is original program flow, not a fixture write to IRAM.

For software bit0x20 bit0 set, original 70A1 reaches a not-yet-qualified read of XDATA5008 at PC70AA and the CPU **fails closed**. No value is fabricated. Independently explored direct C746 entry also preserves separate fail-closed paths: 7E20 zero leads to C752 writing only exactly0x346C=01 then upstream helper's unsupported read at D4F5 or CD45; with bit72 set, unsupported 5008 or000F input is refused. These are limited synthetic entries, not natural chip timing evidence.

## Verified byte and register provenance

- Exact two logical original W2 CODE views, baseline SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`. Owner-only archive SHA256 `81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311`. No original CODE relocated or modified.
- CPU ABI15 native library SHA256 `62635233a9e9c399aab6aef070616a570168d3a9e5dd9db70136cd909c633f13`, unchanged earlier opt-in `w2-reconnect` exact SFR scope.
- XDATA access is modeled **only** for validated PC/address/direction/value pairs; direct/produced/status0/status1 have distinct bus identity. Original producer XDATA7E20 writes are admitted solely at DAE4 with value5A and subsequently read at C749 with same byte. Model input XDATA000F status0 or1 is explicitly supplied; reads permitted only at observed original PCs712F,7147 and (status0)7158, plus status1 original write000F=1 at714D.
- Original scheduler slice starts PC7CCF are manually selected using original 8051 stack/return frame; any UART TI completion at DCD9 is an explicit test observation. No automatic hardware event, device clock, real 000F status source, IRQ admission or W1/W2 transport is shown.
- Original nested DE40 is also manually invoked before main producer, and only its actual IRAM58/59=DF58 write and bounded 6A76→5AE6→DF58 RET is claimed. Without this producer the third callback is stopped before unqualified body.

## Exact verification

**Two complete fresh native processes**, byte-identical result SHA256 `70102d81e2780c61d72d87a3ea9fb35095641041d6915c0ce469b91e37ccbfcd`; combined per-matrix SHA256 `3f925e82d58880a7e1fe5055093cb08fd199d0dff7b28f092734a8d5cfe851a6`.

Per run 1024 cases, each repeated in-process from an exact trusted CPU+XDATA checkpoint:
- 512 direct-entry C746 checks:128 install D2DB,256 zero 7E20 early boundaries,128 set bit72 helper boundaries,64 nested DF58.
- 256 DADF source cases: original DAE4 writes 7E20=5A and DAE5/DAE8 installs C746 in every case;128 install D2DB on the next original computed dispatch;128 helper MMIO bounded refusals;64 nested returns.
- 256 upstream PC7702 cases: original branch reaches DADF and creates 7E20=5A+C746;64 status1 + bit0-clear cases execute original `CLR bit72` at714E and progress to D2DB/BB21/6A76;64 status0 cases do not clear bit72 and do not install D2DB;128 bit0-set cases encounter XDATA5008 first and halt;32 nested DF58 returns within successful group.
- All selected cases include four register banks, both logical W2 views, exactly bounded models, byte-identical two-view comparisons, no additional MMIO defaults or unqualified CPU state changes, and full CPU/XDATA replay equality.

New `emulator/tests/test_w2_gateway_native.py` (blob 1bc08fca3e09eae986f59d023a5e34a31ff34a23, SHA256 9d6a7080de4465649b3a708df82af964dc2ab8ccadb3a96723b546973574e854): seven fail-closed groups cover source-produced vs forged 7E20 reads, exact status0/status1 access order, unknown PC/operand/value, bus identity, malformed trace/snapshot, original JNB and `CLR bit72` opcodes including four bank selections. The **entire** emulator Python suite230/230 PASS in31.745s and native CPU C18 groups/598884 step/trap checks PASS including256 opcode classifications. No new CPU instruction implementation in this stage.

## Reproduction and follow-up

`orico-run --heavy emulator python3 -B -m emulator.tools.w2_gateway_native <verified-owner-original-zip> --out <new-private-file>` twice then `cmp` files. Private full reports `gateway-7702-final-1/2.json` in original-owner EMU scratch only. Sanitized aggregate in `docs/results/E4A_W2_GATEWAY_STATUS.json`.

`orico-run --heavy emulator bash -lc 'python3 -B -m unittest discover -s emulator/tests -q; cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic emulator/core/cpu.c emulator/tests/test_cpu.c -o emulator/build/test_cpu; emulator/build/test_cpu'`.

**Next evidence gap:** locate the *actual* source of status XDATA000F and a physically/boot-reachable event placing execution at original PC7702; trace software bit72 transitions under actual normal W2 reset/interrupt, not by choosing scheduler PC from a fixture. No inference that 000F bit0 is USB reconnect or physical power control. All four formal F03/F05 and G0–G6/EQ release/physical-test blockers unchanged.
