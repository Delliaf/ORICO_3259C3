"""Fail-closed synthetic tests for original W2 auxiliary writer's parent ingress.

Original native CPU tests are separate, using owner-private archive and
unmodified W2 firmware; no original binary bytes embedded here.
"""
from dataclasses import replace
import unittest

from emulator.hardware.bus import BusFault
from emulator.tools.w2_aux_parent_ingress import (
    ParentBus, ParentState, PARENT_4B91, PARENT_C7DC,
    CODE_PINS, SOURCE_WRITE, pin_original
)

class ParentIngressTests(unittest.TestCase):
    def run_site(self,b,pc,op,address,value=None):
        b._pc=pc
        try:
            return b.read(address) if op=="r" else b.write(address,value)
        finally:
            b._pc=None

    def test_strict_original_c7dc_guard_bypass(self):
        for status,expected in ((0,((0xC7DF,"r",0x7E20,0),(SOURCE_WRITE,"w",0x7CFC,1))),
                                (0x5A,((0xC7DF,"r",0x7E20,0x5A),)),
                                (0xFF,((0xC7DF,"r",0x7E20,0xFF),))):
            with self.subTest(status=status):
                b=ParentBus(PARENT_C7DC,read_7e20=status,initial_aux=3)
                self.assertEqual(b.expected,expected)
                before=b.snapshot()
                self.assertEqual(self.run_site(b,0xC7DF,"r",0x7E20),status)
                b.advance()
                if status==0:
                    self.run_site(b,SOURCE_WRITE,"w",0x7CFC,1)
                    b.advance()
                self.assertEqual(b.values[0x7CFC],1 if status==0 else 3)
                after=b.snapshot()
                b.restore(before)
                self.assertEqual(b.snapshot(),before)
                self.assertEqual(self.run_site(b,0xC7DF,"r",0x7E20),status)
                b.advance()
                if status==0:
                    self.run_site(b,SOURCE_WRITE,"w",0x7CFC,1)
                    b.advance()
                self.assertEqual(b.snapshot(),after)

    def test_4b91_zero_path_has_real_3417_read_modify_write(self):
        b=ParentBus(PARENT_4B91,read_3450=0,read_3417=0xA0,initial_aux=3)
        self.assertEqual(b.expected,(
           (0x4B94,"r",0x3450,0),
           (0x4BA7,"w",0x3487,0),
           (0x4BAB,"r",0x3417,0xA0),
           (0x4BAE,"w",0x3417,0xA8),
           (SOURCE_WRITE,"w",0x7CFC,1)))
        for pc,op,addr,v in b.expected:
            if op=="r":self.assertEqual(self.run_site(b,pc,op,addr),v)
            else:self.run_site(b,pc,op,addr,v)
            b.advance()
        self.assertEqual(b.values[0x3417],0xA8)
        self.assertEqual(b.values[0x7CFC],1)

    def test_4b91_nonzero_path_writes_decrement_without_3417_read(self):
        for value in (1,2,255):
            with self.subTest(value=value):
                b=ParentBus(PARENT_4B91,read_3450=value,read_3417=0x12)
                self.assertEqual(b.expected,(
                    (0x4B94,"r",0x3450,value),
                    (0x4BA0,"w",0x3487,value-1),
                    (SOURCE_WRITE,"w",0x7CFC,1)))
                self.assertEqual(self.run_site(b,0x4B94,"r",0x3450),value)
                b.advance()
                self.run_site(b,0x4BA0,"w",0x3487,value-1)
                b.advance()
                self.run_site(b,SOURCE_WRITE,"w",0x7CFC,1)
                b.advance()
                self.assertEqual(b.values[0x3487],value-1)
                self.assertEqual(b.values[0x3417],0x12)

    def test_invalid_operation_address_pc_value_is_atomic(self):
        b=ParentBus(PARENT_C7DC,read_7e20=0)
        for pc,op,addr,val in (
            (0xC7E0,"r",0x7E20,None),
            (0xC7DF,"r",0x7E21,None),
            (0xC7DF,"w",0x7E20,0),
            (0x8593,"w",0x7CFC,1),
            (0xC7DF,"r",0x7CFC,None),
            (0x8593,"w",0x7CFC,256)
        ):
            with self.subTest(pc=pc,op=op,addr=addr):
                before=b.snapshot()
                with self.assertRaises((BusFault,ValueError)):
                    self.run_site(b,pc,op,addr,val)
                self.assertEqual(b.snapshot(),before)
        with self.assertRaises(ValueError):b.inject(((0x7E20,1),))
        with self.assertRaises(ValueError):b.schedule(3,0x7E20,1)

    def test_snapshot_ledger_rejects_forged_bytes_and_event(self):
        b=ParentBus(PARENT_C7DC,read_7e20=0,initial_aux=3)
        self.run_site(b,0xC7DF,"r",0x7E20)
        b.advance()
        self.run_site(b,0x8593,"w",0x7CFC,1)
        b.advance()
        good=b.snapshot()
        fake=[
          replace(good,sites=good.sites[:-1]),
          replace(good,sites=((0,0xC7DF,"r",0x7E20,5),)+good.sites[1:]),
          replace(good,sites=((0,0xC7DE,"r",0x7E20,0),)+good.sites[1:]),
          replace(good,base=replace(good.base,trace=good.base.trace[:-1])),
          replace(good,base=replace(good.base,values=tuple(
            (a,0xEE if a==0x7CFC else v) for a,v in good.base.values))),
          replace(good,base=replace(good.base,profile="untrusted")),
          replace(good,base=replace(good.base,pending=((3,0,0x7CFC,1),),serial=1))
        ]
        for changed in fake:
            with self.subTest(forgery=str(changed)[:80]):
                with self.assertRaises(ValueError):b.restore(changed)
                self.assertEqual(b.snapshot(),good)
        wrong=ParentBus(PARENT_C7DC,read_7e20=0x5A,initial_aux=3)
        with self.assertRaises(ValueError):wrong.restore(good)
        self.assertEqual(wrong.values[0x7CFC],3)

    def test_original_byte_pins_mutation_and_lexical_direct_refs(self):
        from emulator.tools.w2_aux_parent_ingress import PARENT_C7DC
        code=bytearray(65520)
        for pc,hexbytes in CODE_PINS:
            code[pc:pc+len(bytes.fromhex(hexbytes))]=bytes.fromhex(hexbytes)
        class Image:
            def __init__(self,b):self.b=bytes(b)
            def code(self,view,window):
                assert window==2
                return self.b
        self.assertTrue(pin_original(Image(code)))
        code[0xC7E2]^=1
        with self.assertRaises(AssertionError):pin_original(Image(code))

    def test_profiles_are_not_interchangeable(self):
        with self.assertRaises(ValueError):ParentBus(0x858E)
        with self.assertRaises(ValueError):ParentBus(PARENT_C7DC,read_7e20=-1)
        with self.assertRaises(ValueError):ParentBus(PARENT_4B91,initial_aux=256)
        b=ParentBus(PARENT_4B91,read_3450=0)
        other=ParentBus(PARENT_4B91,read_3450=2)
        with self.assertRaises(ValueError):other.restore(b.snapshot())

if __name__=="__main__":unittest.main()
