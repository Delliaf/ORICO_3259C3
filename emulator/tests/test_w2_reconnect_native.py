"""Fail-closed native SFR admission for reviewed W2 reconnect tail sites."""
from dataclasses import replace
import unittest
from emulator.runner import CpuSession

SITES=((0xdd2c,0x8d,0xf9),(0xddcb,0x8d,0xf2),(0x31,0xe8,3))

def probe(pc,code,profile='w2-reconnect'):
    original=bytearray(pc+len(code))
    original[pc:]=bytes(code)
    return CpuSession(bytes(original),pc,ie_map=(),startup_latches=profile)

class NativeReconnectRegionTests(unittest.TestCase):
    def test_only_exact_original_immediate_writes(self):
        for pc,reg,value in SITES:
            with self.subTest(pc=pc):
                with probe(pc,(0x75,reg,value)) as c:
                    step=c.step()
                    self.assertEqual(step['reason'],'ok')
                    self.assertEqual(c.state()['sfr'][reg-0x80],value)
                for profile in (None,'w2-return','w2-copy'):
                    with probe(pc,(0x75,reg,value),profile) as c:
                        before=c.snapshot();f=c.step()
                        self.assertEqual((f['reason'],f['address'],f['write']),('unmodeled-sfr',reg,True))
                        self.assertEqual(c.snapshot(),before)

    def test_wrong_site_value_opcode_and_reads_refuse_atomically(self):
        for pc,reg,value in SITES:
            for new_pc,code in (
                (pc-3,(0x75,reg,value)),
                (pc,(0x75,reg,value^1)),
                (pc,(0xf5,reg)),
                (pc,(0xe5,reg)),
            ):
                with self.subTest(pc=pc,test_pc=new_pc,code=code),probe(new_pc,code) as c:
                    before=c.snapshot();f=c.step()
                    self.assertEqual((f['reason'],f['address']),('unmodeled-sfr',reg))
                    self.assertEqual(c.snapshot(),before)
            with probe(pc,(0x75,reg,value,0xe5,reg)) as c:
                self.assertEqual(c.step()['reason'],'ok')
                before=c.snapshot();f=c.step()
                self.assertEqual((f['reason'],f['address'],f['write']),('unmodeled-sfr',reg,False))
                self.assertEqual(c.snapshot(),before)

    def test_legacy_and_reconnect_profiles_not_interchangeable(self):
        for pc,reg,value in SITES:
            with probe(pc,(0x75,reg,value)) as a,probe(pc,(0x75,reg,value),'w2-return') as b:
                snap=a.snapshot()
                with self.assertRaises(ValueError):b.restore(snap)
                self.assertEqual(a.step()['reason'],'ok')
                with self.assertRaises(ValueError):a.restore(b.snapshot())

    def test_original_tail_bit_branch_is_cpu_only(self):
        # The original branch at 002E is a JNB on IRAM bit0.
        # 0031 is the reviewed optional vendor SFR E8 write; 0036/0038
        # set architectural IE bits. None emits peripheral readiness.
        code=bytearray(0x3b)
        code[0x2e:0x3b]=bytes.fromhex('30 00 05 75 e8 03 80 02 d2 a8 d2 af 22')
        for mode,expected_ie,expected_e8 in ((0,0x81,0),(1,0x80,3)):
            with CpuSession(bytes(code),0x2e,ie_map=(),startup_latches='w2-reconnect') as c:
                s=c.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
                i[0x20]=mode;i[0x70:0x72]=bytes((0xff,0xff));r[1]=0x71
                c.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
                steps=[]
                for _ in range(8):
                    if c.pc==0xffff:break
                    f=c.step();self.assertEqual(f['reason'],'ok');steps.append(f['pc'])
                self.assertEqual(c.pc,0xffff)
                self.assertEqual(c.state()['sfr'][0x28]&0x81,expected_ie)
                self.assertEqual(c.state()['sfr'][0x68],expected_e8)
                self.assertEqual(c.state()['sfr'][1],0x6f)
                self.assertEqual((0x31 in steps),(mode==1))
                self.assertEqual((0x36 in steps),(mode==0))
                self.assertIn(0x38,steps)

