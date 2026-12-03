import unittest
from dataclasses import replace
from emulator.hardware.bus import Bus,Region
from emulator.runner import CpuSession
from emulator.tools.w2_diag_startup import rmw_contract,header_observation
from emulator.tools.w2_second_block import block_contract,block_observation

def fixture(pc,ins):
    return bytes(pc)+bytes.fromhex(ins)

class W2CopyTests(unittest.TestCase):
    def test_exact_native_scope(self):
        for mode,pc,ins,ok in (
            ('w2-uart',0xab08,'8e 85',False),
            ('w2-copy',0xab08,'8e 85',True),
            ('w2-copy',0xab07,'8e 85',False),
            ('w2-copy',0xab08,'75 85 01',False),
            ('w2-copy',0xab0a,'8f 84',True),
            ('w2-copy',0xab0a,'8f 85',False),
            ('w2-copy',0xab0c,'75 86 00',True),
            ('w2-copy',0xab0c,'75 86 01',False),
            ('w2-copy',0xab0f,'05 86',True),
            ('w2-copy',0xab0e,'05 86',False),
            ('w2-copy',0xab11,'e0',False),
            ('w2-copy',0xab13,'15 86',False),
        ):
            with self.subTest(mode=mode,pc=pc,ins=ins):
                with CpuSession(fixture(pc,ins),pc,ie_map=(),startup_latches=mode) as c:
                    s=c.snapshot();r=c.step()
                    self.assertEqual(r['reason'],'ok' if ok else 'unmodeled-sfr')
                    if not ok:self.assertEqual(c.snapshot(),s)

    def test_dual_pointer_copy_and_mid_snapshot(self):
        # Minimal synthetic fixture of the bounded instruction sequence.
        code=bytearray(0xab1c)
        code[0x1000:0x1003]=bytes.fromhex('12 ab 00')
        code[0xab00:0xab1c]=bytes.fromhex('a2 af c2 af 8c 83 8d 82 8e 85 8f 84 75 86 00 05 86 e0 a3 15 86 f0 a3 db f6 92 af 22')
        for bank in range(4):
            for ea in (0,0x80):
                for n in (1,24,32):
                    b=Bus((Region(0x20f8,0x2117,'synthetic source'),Region(0x30fc,0x311b,'synthetic destination')))
                    pattern=bytes((17*i+bank+ea)&255 for i in range(n))
                    b.inject(tuple((0x20f8+i,v) for i,v in enumerate(pattern)))
                    with CpuSession(bytes(code),0x1000,bus=b,ie_map=(),startup_latches='w2-copy') as c:
                        s=c.snapshot();iram=bytearray(s.iram);sr=bytearray(s.sfr)
                        sr[0x50]=bank*8;sr[0x28]=ea|4
                        iram[bank*8+3:bank*8+8]=bytes((n,0x30,0xfc,0x20,0xf8))
                        c.restore(replace(s,iram=bytes(iram),sfr=bytes(sr)))
                        before=c.snapshot();r=c.run(32,[0xab11]);self.assertEqual(r['stop'],'breakpoint')
                        mid=c.snapshot();self.assertEqual(mid.sfr[6],1)
                        self.assertEqual(c.run(2048,[0x1003])['stop'],'breakpoint')
                        end=c.snapshot()
                        self.assertEqual(end.sfr[6],0);self.assertEqual(end.sfr[1],before.sfr[1])
                        self.assertEqual(end.sfr[0x28],ea|4)
                        self.assertEqual(end.sfr[2]+256*end.sfr[3],0x30fc+n)
                        self.assertEqual(end.sfr[4]+256*end.sfr[5],0x20f8+n)
                        self.assertEqual(bytes(b.values[0x30fc+i] for i in range(n)),pattern)
                        events=[(op,a,v) for _,op,a,v,out in b.trace if op in ('read','write')]
                        self.assertEqual(events,[t for i,v in enumerate(pattern) for t in (('read',0x20f8+i,v),('write',0x30fc+i,v))])
                        c.restore(mid);c.run(2048,[0x1003]);self.assertEqual(c.snapshot(),end)
                        with self.assertRaises(ValueError):c.restore(replace(mid,pc=0x1003))

    def test_wrong_active_opcode(self):
        with CpuSession(fixture(0xab11,'f0'),0xab11,ie_map=(),startup_latches='w2-copy') as c:
            s=c.snapshot();v=bytearray(s.sfr);v[6]=1
            c.restore(replace(s,sfr=bytes(v)));s=c.snapshot();r=c.step()
            self.assertEqual((r['reason'],r['address']),('unmodeled-sfr',0x86))
            self.assertEqual(c.snapshot(),s)
        with CpuSession(b'\x00',ie_map=(),startup_latches='w2-uart') as a,CpuSession(b'\x00',ie_map=(),startup_latches='w2-copy') as b:
            with self.assertRaises(ValueError):b.restore(a.snapshot())

    def test_order_and_verified_image_only(self):
        for obs in ((0,None,1,None,None),(True,0,0,0,0),(0,)*4):
            with self.assertRaises(ValueError):rmw_contract(obs)
        self.assertEqual(len(rmw_contract((0,)*5)),270)
        for fn in (header_observation,block_observation):
            with self.assertRaises(ValueError):fn(bytes(524288),0)
        data=bytes(1024)
        for busy in ((None,0),(0,None)):
            c=block_contract(0,busy,data,1)
            self.assertEqual(c[-1],(0xdee1,'wait',0x714c,1))
            self.assertNotIn('ready',[t[1] for t in c])
        c=block_contract(0,(0,0),None,1)
        self.assertEqual(c[-1],(0x9711,'w',0x34aa,1))
        self.assertNotIn(0x3800,[t[2] for t in c])

if __name__=='__main__':unittest.main()
