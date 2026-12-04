"""Fail-closed synthetic controls for original 7686 producer -> 7CD0 dispatcher.

No vendor bytes; pinned full original CODE separately executes via private ZIP.
"""
from dataclasses import replace
import unittest
from emulator.hardware.bus import BusFault
from emulator.tools.w2_aux_producer_dispatch import (
  ProducerBus,ProducerState,SOURCE_CODE,ENTRY,PRODUCER,DISPATCH,
  CALLBACK,WRITER,pin
)

class ProducerDispatchContractTests(unittest.TestCase):
 def site(self,b,pc,op,a,v=None):
  b._pc=pc
  try:return b.read(a) if op=="r" else b.write(a,v)
  finally:b._pc=None

 def test_unmodified_producer_initial_7e20_independent_write05(self):
  for initial in (0,0x5A,0xFF):
   with self.subTest(initial=initial):
    b=ProducerBus(initial,3)
    self.assertEqual(b.expected,(
      (0x7697,"w",0x7E20,5),
      (0xC7DF,"r",0x7E20,5)))
    initial_snapshot=b.snapshot()
    self.site(b,0x7697,"w",0x7e20,5);b.advance()
    self.assertEqual(b.values[0x7e20],5)
    self.assertEqual(self.site(b,0xC7DF,"r",0x7E20),5);b.advance()
    self.assertEqual(b.values[0x7CFC],3)
    end=b.snapshot()
    b.restore(initial_snapshot)
    self.site(b,0x7697,"w",0x7E20,5);b.advance()
    self.site(b,0xC7DF,"r",0x7E20);b.advance()
    self.assertEqual(b.snapshot(),end)

 def test_explicit_clear_is_separate_event_not_cpu_write(self):
  b=ProducerBus(0x5A,3,clear=True)
  initial=b.snapshot()
  self.site(b,0x7697,"w",0x7E20,5);b.advance()
  self.assertEqual(b.values[0x7E20],5)
  b.inject(((0x7E20,0),))
  self.assertEqual(b.values[0x7E20],0)
  self.assertEqual(self.site(b,0xC7DF,"r",0x7E20),0);b.advance()
  self.site(b,0x8593,"w",0x7CFC,1);b.advance()
  self.assertEqual(b.values[0x7CFC],1)
  self.assertEqual([x[2] for x in b.sites],["w","event","r","w"])
  self.assertEqual([x[1] for x in b.trace],["write","event","read","write"])
  end=b.snapshot()
  b.restore(initial)
  self.site(b,0x7697,"w",0x7E20,5);b.advance()
  b.inject(((0x7E20,0),))
  self.site(b,0xC7DF,"r",0x7E20);b.advance()
  self.site(b,0x8593,"w",0x7CFC,1);b.advance()
  self.assertEqual(b.snapshot(),end)

 def test_original_bit7d_alt_selects_deec_without_writing_7e20(self):
  b=ProducerBus(0x5A,3,source_bit=1)
  self.assertEqual(b.expected,())
  self.assertEqual(b.values[0x7e20],0x5A)
  with self.assertRaises((ValueError,BusFault)):
   self.site(b,0x7697,"w",0x7E20,5)
  with self.assertRaises(ValueError):b.inject(((0x7E20,0),))
  self.assertEqual(b.snapshot().sites,())

 def test_bad_pc_address_direction_value_is_atomic(self):
  b=ProducerBus(0,0,clear=True)
  for pc,op,a,v in (
      (0x7696,"w",0x7e20,5),
      (0x7697,"w",0x7e20,4),
      (0x7697,"r",0x7e20,None),
      (0x7697,"w",0x7e21,5),
      (0xC7DF,"r",0x7E20,None),
      (0x8593,"w",0x7CFC,1),
      (0x7697,"w",0x7e20,256),
  ):
   with self.subTest(pc=pc,op=op,a=a):
    before=b.snapshot()
    with self.assertRaises((ValueError,BusFault)):
     self.site(b,pc,op,a,v)
    self.assertEqual(b.snapshot(),before)
  with self.assertRaises(ValueError):b.inject(((0x7e20,0),))
  with self.assertRaises(ValueError):b.schedule(9,0x7e20,0)

 def test_mutated_snapshot_rejected_before_cpu_restore(self):
  b=ProducerBus(0x5A,3,clear=True)
  self.site(b,0x7697,"w",0x7e20,5);b.advance()
  b.inject(((0x7E20,0),))
  self.site(b,0xC7DF,"r",0x7e20);b.advance()
  self.site(b,0x8593,"w",0x7cfc,1);b.advance()
  s=b.snapshot()
  bad=(
    replace(s,sites=s.sites[:-1]),
    replace(s,sites=((0,0x7697,"w",0x7e20,4),)+s.sites[1:]),
    replace(s,sites=(s.sites[0],(s.sites[1][0],None,"event",0x7e20,1),*s.sites[2:])),
    replace(s,base=replace(s.base,trace=s.base.trace[:-1])),
    replace(s,base=replace(s.base,profile="foreign")),
    replace(s,base=replace(s.base,pending=((6,0,0x7e20,0),),serial=1)),
    replace(s,base=replace(s.base,values=((0x7cfc,0),(0x7e20,0)))),
  )
  for forged in bad:
   with self.subTest(forged=str(forged)[:50]):
    with self.assertRaises(ValueError):b.restore(forged)
    self.assertEqual(b.snapshot(),s)
  other=ProducerBus(0x5A,3,clear=False)
  with self.assertRaises(ValueError):other.restore(s)

 def test_pins_original_literal_producer_and_native_scheduler_start(self):
  code=bytearray(65520)
  for pc,raw in SOURCE_CODE:
   b=bytes.fromhex(raw)
   code[pc:pc+len(b)]=b
  class FakeImage:
   def __init__(self,data):self.data=bytes(data)
   def code(self,view,window):
    assert window==2
    return self.data
  self.assertTrue(pin(FakeImage(code)))
  self.assertEqual(DISPATCH,0x7CD0) # 7CCF is INSIDE prior LCALL instruction
  self.assertEqual(code[0x7CD0:0x7CD3],bytes.fromhex("85 68 66"))
  code[0x7697]^=1
  with self.assertRaises(AssertionError):pin(FakeImage(code))

 def test_only_exact_profile_values_admitted(self):
  with self.assertRaises(ValueError):ProducerBus(256,0)
  with self.assertRaises(ValueError):ProducerBus(0,-1)
  with self.assertRaises(ValueError):ProducerBus(0,0,source_bit=True,clear=True)
  with self.assertRaises(ValueError):ProducerBus(0,0,source_bit=2)
  with self.assertRaises(ValueError):ProducerBus(0,0,clear=1)

if __name__=="__main__":unittest.main()
