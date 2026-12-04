"""Fail-closed source-only controls for W2 callback chain XDATA."""
from dataclasses import replace
import unittest
from emulator.runner import CpuSession
from emulator.hardware.bus import BusFault
from emulator.tools.w2_callback_chain import (
    ChainBus,ChainState,ACCESS,PRODUCERS,SETTER,TAIL_RET,TAIL_UART,NESTED_SETTER,NESTED_RET)

class W2ChainTests(unittest.TestCase):
    def test_explicit_bus_accesses_and_replay(self):
        for signal in (0,1):
            with self.subTest(signal=signal):
                b=ChainBus(signal)
                before=b.snapshot()
                b._pc=0xbb2e
                self.assertEqual(b.read(0),signal*2)
                b._pc=0xbb37
                b.write(0x7203,0x80)
                b._pc=0xdd34
                b.write(0x7071,2)
                b._pc=None
                b.advance()
                after=b.snapshot()
                self.assertEqual(len(after.sites),3)
                b.restore(before)
                self.assertEqual(b.snapshot(),before)
                b.restore(after)
                self.assertEqual(b.snapshot(),after)

    def test_mode_one_write_and_external_events_refused(self):
        b=ChainBus(0)
        before=b.snapshot()
        for func in (lambda:b.inject(((0,2),)),lambda:b.schedule(3,0,2)):
            with self.assertRaises(ValueError):func()
            self.assertEqual(b.snapshot(),before)
        b._pc=0xddd2
        b.write(0x7071,0);b._pc=None
        self.assertEqual(dict(b.snapshot().values)[0x7071],0)

    def test_wrong_pc_address_value_or_operation_is_atomic(self):
        for signal in (0,1):
            for pc,op,adr,val in ((0xbb2f,'r',0,signal*2),(0xbb2e,'r',0x7071,0x55),
                                  (0xbb2e,'w',0,2),(0xbb37,'w',0x7203,0x40),
                                  (0xdd34,'w',0x7071,0),(0xddd2,'w',0x7071,2),
                                  (0x1234,'w',0x7071,0)):
                with self.subTest(pc=pc,op=op,signal=signal):
                    b=ChainBus(signal)
                    b._pc=pc;initial=b.snapshot()
                    with self.assertRaises(BusFault):
                        b.read(adr) if op=='r' else b.write(adr,val)
                    self.assertEqual(b.snapshot(),initial)
                    b._pc=None

    def test_snapshot_rejects_site_trace_and_overlay_tamper(self):
        b=ChainBus(0);b._pc=0xbb2e;b.read(0);b._pc=0xddd2;b.write(0x7071,0);b._pc=None;b.advance()
        good=b.snapshot()
        mutations=(replace(good,sites=good.sites[:-1]),
                   replace(good,sites=((0xbb2f,'r',0,0),good.sites[1])),
                   replace(good,trace=(replace_tuple(good.trace[0],3,2),good.trace[1])),
                   replace(good,values=tuple((a,0x99 if a==0x7071 else v) for a,v in good.values)),
                   replace(good,profile='wrong'),
                   replace(good,pending=((2,0,0,2),),serial=1))
        for bad in mutations:
            with self.subTest(bad=str(bad)[:70]):
                with self.assertRaises(ValueError):b.restore(bad)
                self.assertEqual(b.snapshot(),good)

    def test_exact_producer_inventory_and_scope(self):
        self.assertEqual(len(PRODUCERS),6)
        self.assertEqual(len(set(PRODUCERS)),6)
        self.assertEqual(SETTER,bytes.fromhex('75 68 d2 75 69 db'))
        self.assertEqual(TAIL_UART,bytes.fromhex('7f 6c 02 dc d9'))
        self.assertEqual(TAIL_RET,bytes.fromhex('22'))
        self.assertEqual(len(ACCESS),5)
        self.assertEqual(NESTED_SETTER,bytes.fromhex('c2 0c 75 58 df 75 59 58 22'))

    def test_native_nested_setter_and_computed_dispatch(self):
        # Synthetic CODE container for original fixed bytes; the private
        # original image is verified separately by the full CLI matrix.
        code=bytearray(NESTED_RET+1)
        code[0xde40:0xde49]=NESTED_SETTER
        code[NESTED_RET]=0x22
        code[0x5ae6:0x5aec]=bytes.fromhex('8a 83 89 82 e4 73')
        code[0x6a76:0x6a83]=bytes.fromhex('85 58 56 85 59 57 aa 56 a9 57 12 5a e6')
        for rb,bit in ((b,m) for b in range(4) for m in (False,True)):
            with self.subTest(rb=rb,bit=bit),CpuSession(bytes(code),0xde40,ie_map=(),
                                                         startup_latches='w2-reconnect') as cpu:
                s=cpu.snapshot()
                i=bytearray(s.iram);r=bytearray(s.sfr)
                i[0x21]=0x10 if bit else 0
                i[0x70:0x72]=bytes((0xff,0xff))
                r[0x50]=rb*8;r[1]=0x71
                cpu.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
                seen=[]
                while cpu.pc!=0xffff:
                    f=cpu.step();self.assertEqual(f['reason'],'ok')
                    seen.append(f['pc'])
                    self.assertLess(len(seen),8)
                self.assertEqual(seen,[0xde40,0xde42,0xde45,0xde48])
                self.assertEqual(cpu.state()['iram'][0x58:0x5a],bytes((0xdf,0x58)))
                self.assertFalse(cpu.state()['iram'][0x21]&0x10)
                s=cpu.snapshot();cpu.restore(replace(s,pc=0x6a76))
                seen=[];targets=[]
                while cpu.pc!=0x6a83:
                    f=cpu.step();self.assertEqual(f['reason'],'ok')
                    seen.append(f['pc'])
                    if f['pc']==0x5aeb:targets.append(cpu.pc)
                    self.assertLess(len(seen),15)
                self.assertEqual(targets,[NESTED_RET])
                self.assertEqual(seen[-1],NESTED_RET)
                self.assertEqual(cpu.state()['sfr'][1],0x6f)
                self.assertEqual(cpu.state()['iram'][0x56:0x58],bytes((0xdf,0x58)))

    def test_unqualified_nested_pointer_not_silently_supplied(self):
        code=bytearray(NESTED_RET+1)
        code[0x5ae6:0x5aec]=bytes.fromhex('8a 83 89 82 e4 73')
        code[0x6a76:0x6a83]=bytes.fromhex('85 58 56 85 59 57 aa 56 a9 57 12 5a e6')
        with CpuSession(bytes(code),0x6a76,ie_map=(),startup_latches='w2-reconnect') as cpu:
            seen=[]
            for _ in range(9):
                f=cpu.step()
                self.assertEqual(f['reason'],'ok')
                seen.append(f['pc'])
            self.assertEqual(seen[-1],0x5aeb)
            self.assertEqual(cpu.pc,0)
            self.assertEqual(cpu.state()['iram'][0x58:0x5a],bytes((0,0)))

def replace_tuple(row,offset,value):
    updated=list(row);updated[offset]=value;return tuple(updated)
