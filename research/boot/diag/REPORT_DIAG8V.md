# DIAG.8v — original W2 four D903 callers and B89F scoped callback-shadow cancel

2026-12-04, stock firmware original unchanged. DIAG basic original evidence continues after DIAG.8t; no device access or hardware operations. Exact baseline SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`, original owner archive SHA256 `81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311`, original W2 logical views 0/1 identical. Pinned EMU native ABI15 source `3fcd1e8d4da4daad0c1bfa87b4e370147840bf2d`, scratch-built unmodified `liborico_cpu.so` SHA256 `62635233a9e9c399aab6aef070616a570168d3a9e5dd9db70136cd909c633f13`, Python3.12.3/GCC13.3.0. Original CPU code data and selected site are not modified; test uses original native W2 architecture with strictly bounded synthetic XDATA/IRAM, no hardware.

## New original-code provenance and behavior

Four **literal original W2 LCALL D903** machine sites found in matching original W2 views: `7F7C`, `917E`, `B89F`, `B8BA`; each direct opcode `12 D9 03`. Distinct surrounding original instructions return to `7F7F`, `9181`, `B8A2`, `B8BD` respectively, each followed by original JC (opcode40), except `B8A2 JNC +0D` (opcode50). This is an exact-literal caller inventory, not an exhaustive indirect/IRQ origin proof.

Original `D903` source bytes `90 00 02 E0 30 E4 04 C2 07 C3 22 D2 07 D3 22`: reads exactly `XDATA0x0002`, tests accumulator bit4 and sets software bit07 plus C=1 when bit4=0; clears software bit07 plus C=0 when bit4=1. Original return uses native LCALL/RET stack, not a synthetic direct entry to D903.

`original_d903_calls_8v.py`: **256/256** cases = two original W2 views × four literal caller sites × four explicit XDATA2 values `00,10,EF,FF` × four register banks × two initial software bit07 states. Original LCALL→D903→RET→real caller JC/JNC runs **2048 original native instructions**, exact stack restored to SP6F, PSW C consistent with original branch, no unexpected XDATA accesses (only D906 reads address0002); original branch target and bit07 checked in every case; both W2 views equal. Output SHA256 `37fb5cab6bbfa45c04d0bcb8a3592f035b8c4850392c92b8fccccc099efd47cd`, repeated byte-identical. Two false-oracle controls (wrong flag polarity and wrong caller branch direction) rejected exit1.

`original_b89f_shadow_8v.py`: **384/384** bounded cases = both W2 views ×4 register banks ×4 explicit XDATA2 values ×3 distinct preseeded XDATA3422/23 callback pairs ×2 initial callback-bit15 ×2 initial software-bit07. Native original `B89F:LCALL D903` then `B8A2:JNC +0D`:
- With XDATA0002 bit4=0, D903 sets C=1, JNC not taken, **original LCALL DD40 executes from B8A4**, clearing bit15 and both XDATA3422/23 shadow bytes. **192/192** matching cases, PC stops at B8A7 before unrelated function.
- With XDATA0002 bit4=1, D903 clears C=0, JNC taken to B8B1; original DD40 not called. **192/192** matching cases, both shadow bytes and bit15 preserved unchanged. No shadow read/write in this branch.
- **4608 original instructions**, exact XDATA site permissions D906 read0002 and DD46/DD48 two shadow writes, no arbitrary MMIO region. Result SHA256 `2523ca1e947dc68a75e995065b871aefe07d37bb4a3cbc3990042dcf7895fa99`, repeat identical. Wrong-cancel-polarity oracle rejected exit1.

**Combined:** 640 stock-original native cases across distinct matrices, 6656 retired original instructions, two positive logs repeated byte-equal, three false-oracle controls rejected. These are **not 640 independent physical tests**, and use the same EMU engine/firmware fixtures; bounded machine-code evidence (A) conditional on specifically seeded inputs, not an independent hardware oracle.

## What this adds and what remains unknown

This establishes *new local machine-code control-flow evidence* for original software helper provenance: D903 is **actually called** by four literal W2 sites; its carry return directly controls the next original branch. The B89F branch clears stock callback shadow in one condition and preserves it in the other, linking DIAG.8r shadow model to a genuinely different original caller. **No ordinary reset→IRQ/event→B89F entry or physical link-loss event is proven**; no CPU, bus, voltage, stop/flush delivery, disk park or flash persistence proof. XDATA2 is explicitly synthetic in tests. Historical physical owner MMIO `XDATA7058=54` is a distinct byte/time; it was not jointly sampled with XDATA2, so cannot be merged into a real event oracle. Native status software may branch for unrelated reasons; no protective-hardware claim.

## Reproduction (offline only)

Fresh private DIAG scratch with exported pinned EMU source compiled via `python3 -B -m emulator.tools.build`, verified original owner ZIP (read-only):
```sh
python3 -B original_d903_calls_8v.py ORIGINAL_OWNER_ZIP > callers.json
python3 -B original_b89f_shadow_8v.py ORIGINAL_OWNER_ZIP > shadow.json
# Re-run and compare exact byte identity, hashes above.
python3 -B original_d903_calls_8v.py ORIGINAL_OWNER_ZIP --wrong-bit-polarity  # expected exit1
python3 -B original_d903_calls_8v.py ORIGINAL_OWNER_ZIP --wrong-branch-oracle # expected exit1
python3 -B original_b89f_shadow_8v.py ORIGINAL_OWNER_ZIP --wrong-cancel-polarity # expected exit1
```
No device command or modified firmware used. Next DIAG step: independently obtain ordinary event/IRQ admission to these caller sites, and determine whether stock XDATA2 and real MMIO7058 states can ever be observed **simultaneously** without altering the observed idle events. Until then neither EQ1 stock recovery feasibility nor real transport reconnect behavior is certified.
