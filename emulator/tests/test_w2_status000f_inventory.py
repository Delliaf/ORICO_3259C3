"""Source-only negatives for original W2 XDATA000F status inventory.

Native owner-original matrix with the pinned independent Ghidra export is a
separate explicit CLI run; these unittest controls require no original ZIP.
"""
from dataclasses import replace
import unittest

from emulator.hardware.bus import BusFault
from emulator.runner import CpuSession
from emulator.tools.w2_status000f_inventory import (
    StatusBus, StatusState, INITIAL_VALUES, SEMANTICS, PROBES,
    DPTR_LITERAL_SITES, STATUS_READ_SITES, DIRECT_WRITER_SITES,
    ITERATED_WRITER_SITES, SOURCE_ANCHORS, classify, permitted,
)

class OriginalStatus000FSourceTests(unittest.TestCase):
    def assert_reject(self,b,op,pc,address,value=None):
        b._pc=pc
        before=b.snapshot()
        with self.assertRaises(BusFault):
            b.read(address) if op=="r" else b.write(address,value)
        self.assertEqual(b.snapshot(),before)
        b._pc=None

    def test_exact_pinned_source_anchors_and_ghidra_boundaries(self):
        code=bytearray(65520)
        for pc in DPTR_LITERAL_SITES:code[pc:pc+3]=b"\x90\x00\x0f"
        for pc,hx in SOURCE_ANCHORS:
            pat=bytes.fromhex(hx);code[pc:pc+len(pat)]=pat
        starts=set(DPTR_LITERAL_SITES+STATUS_READ_SITES+
                   tuple(pc for pc,_ in DIRECT_WRITER_SITES)+
                   tuple(pc for pc,_ in ITERATED_WRITER_SITES))
        result=classify(bytes(code),starts)
        self.assertEqual(result["literal_dptr_000f_count"],13)
        self.assertEqual(result["direct_writes_to_000f_with_constant_0x10"],0)
        self.assertFalse(result["global_indirect_alias_writers_proven_exhaustive"])
        for bad in (starts-{0xcea1}, starts-{0xb7f5}):
            with self.assertRaises(AssertionError):classify(bytes(code),bad)
        code[0x8200:0x8203]=b"\x90\x00\x0f"
        with self.assertRaises(AssertionError):classify(bytes(code),starts)
        code[0x8200:0x8203]=bytes(3)
        code[0xdb7b]=0
        with self.assertRaises(AssertionError):classify(bytes(code),starts)

    def test_opposing_models_replay_original_write_effects(self):
        for initial in INITIAL_VALUES:
            for value,pc in ((0x20,0xcea1),(0x01,0x97ac),(0xff,0xdb86)):
                for semantics in SEMANTICS:
                    with self.subTest(initial=initial,value=value,semantics=semantics):
                        bus=StatusBus(initial,semantics)
                        bus._pc=pc;bus.write(0xf,value);bus._pc=None
                        expected=(value if semantics=="ram-mirror" else (initial&(~value&255)))
                        self.assertEqual(bus.values[0xf],expected)
                        state=bus.snapshot()
                        bus.restore(state)
                        self.assertEqual(state,bus.snapshot())

    def test_native_8051_source_writes_have_two_explicit_outcomes(self):
        code=bytearray(65520)
        code[0xce9c:0xcea2]=bytes.fromhex("90 00 0f 74 20 f0")
        for semantics,want in (("ram-mirror",0x20),("w1c-counterfactual",0x11)):
            with self.subTest(semantics=semantics):
                bus=StatusBus(0x11,semantics)
                with CpuSession(bytes(code),0xce9c,bus=bus,ie_map=(),
                                startup_latches="w2-reconnect") as cpu:
                    pcs=[]
                    while cpu.pc!=0xcea2:
                        f=bus.step(cpu)
                        self.assertEqual(f["reason"],"ok")
                        pcs.append(f["pc"])
                        self.assertLess(len(pcs),4)
                    self.assertEqual(pcs,[0xce9c,0xce9f,0xcea1])
                    self.assertEqual(bus.sites,[(0xcea1,"w",0xf,0x20)])
                    self.assertEqual(bus.values[0xf],want)

    def test_unqualified_write_or_read_does_not_change_bus(self):
        bus=StatusBus(0x10,"ram-mirror")
        for pc,op,address,value in (
            (0xcea2,"w",0xf,0x20),
            (0xcea1,"w",0xf,0x10),
            (0x97ac,"w",0xf,0x10),
            (0x97ac,"r",0xf,None),
            (0x7147,"r",0xe,None),
            (0xb7ff,"r",0xf,None),
            (0xdb86,"w",0xe,0xff),
            (0xdb82,"w",0xf,0xff),
        ):
            with self.subTest(pc=pc,op=op,address=address,value=value):
                self.assert_reject(bus,op,pc,address,value)

    def test_snapshot_history_forgery_is_rejected(self):
        bus=StatusBus(0xff,"w1c-counterfactual")
        bus._pc=0xcea1;bus.write(0xf,0x20)
        bus._pc=None;bus.advance()
        good=bus.snapshot()
        bad=(
            replace(good,sites=()),
            replace(good,sites=((0xcea2,"w",0xf,0x20),)),
            replace(good,trace=()),
            replace(good,values=tuple((a,0xff if a==0xf else v) for a,v in good.values)),
            replace(good,profile="untrusted"),
            replace(good,pending=((2,0,0xf,0x10),)),
            replace(good,serial=1),
        )
        for mutation in bad:
            with self.subTest(mutation=str(mutation)[:65]):
                with self.assertRaises(ValueError):bus.restore(mutation)
                self.assertEqual(bus.snapshot(),good)

    def test_profiles_never_cross_semantics_or_initial_byte(self):
        for left,right in ((StatusBus(0x10,"ram-mirror"),StatusBus(0x10,"w1c-counterfactual")),
                           (StatusBus(0x11,"ram-mirror"),StatusBus(0x10,"ram-mirror"))):
            with self.assertRaises(ValueError):right.restore(left.snapshot())
        for init in (None,False,1,0x12,0x20,256,"0x10"):
            with self.assertRaises(ValueError):StatusBus(init)
        for semantics in (None,"auto","physical",0,False):
            with self.assertRaises(ValueError):StatusBus(0x10,semantics)
        bus=StatusBus(0x10)
        with self.assertRaises(ValueError):bus.inject(((0xf,0xff),))
        with self.assertRaises(ValueError):bus.schedule(1,0xf,0xff)

    def test_inventory_does_not_claim_hardware_event_semantics(self):
        self.assertEqual(len(PROBES),5)
        self.assertEqual(len(DPTR_LITERAL_SITES),13)
        self.assertEqual(len(STATUS_READ_SITES),11)
        self.assertEqual(dict(DIRECT_WRITER_SITES),{0x714d:1,0x916f:1,0x97ac:1,0xcea1:0x20})
        self.assertEqual(dict(ITERATED_WRITER_SITES)[0xdb86],0xf)
        self.assertEqual(len(permitted(0)),10)
        self.assertNotIn((0xcea1,"w",0xf,0x10),permitted(0))

if __name__=="__main__":unittest.main()
