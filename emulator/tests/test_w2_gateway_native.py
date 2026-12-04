"""Fail-closed contracts for original W2 7702/DADF/C746/714E handoff.

These are synthetic source-level controls only. The actual-original native
matrix is separately executed against the verified owner-private archive.
"""
from dataclasses import replace
import unittest
from emulator.hardware.bus import BusFault
from emulator.runner import CpuSession
from emulator.tools.w2_gateway_native import (
    GatewayBus,GatewayState,PRODUCER_ENTRY,PRODUCER_WRITE,PRODUCER_CODE,
    GATEWAY_READ,STATUS_READS,STATUS_ACK_WRITE,STATUS_CLEAR_BIT,
    TRIGGER,TRIGGER_PREFIX,transition_allowed)

class GatewayNativeTests(unittest.TestCase):
    def assert_reject(self,b,operation,pc,a,v=None):
        b._pc=pc
        before=b.snapshot()
        with self.assertRaises(BusFault):
            b.read(a) if operation=='r' else b.write(a,v)
        self.assertEqual(b.snapshot(),before)
        b._pc=None

    def test_original_latch_cannot_be_faked_by_unqualified_read(self):
        for status in (0,1):
            b=GatewayBus(0,0,produced=True,transition_status=status)
            self.assertEqual(b.values[0x7e20],0)
            self.assert_reject(b,'r',GATEWAY_READ,0x7e20)
            b._pc=PRODUCER_WRITE
            b.write(0x7e20,0x5a);b._pc=None
            self.assertEqual(b.values[0x7e20],0x5a)
            b._pc=GATEWAY_READ
            self.assertEqual(b.read(0x7e20),0x5a);b._pc=None
            s=b.snapshot()
            b.restore(s)
            self.assertEqual(b.snapshot(),s)
            self.assert_reject(b,'w',PRODUCER_WRITE,0x7e20,0)
            self.assert_reject(b,'w',PRODUCER_WRITE+1,0x7e20,0x5a)
            self.assert_reject(b,'r',GATEWAY_READ+1,0x7e20)
            self.assertEqual(b.snapshot(),s)

    def test_status_0_vs_1_exact_read_write_paths(self):
        for status in (0,1):
            with self.subTest(status=status):
                b=GatewayBus(0,1,produced=True,transition_status=status)
                self.assertEqual(b.values[0x000f],status)
                for pc in STATUS_READS[:2]:
                    b._pc=pc;self.assertEqual(b.read(0x000f),status)
                if status:
                    self.assert_reject(b,'r',STATUS_READS[2],0x000f)
                    b._pc=STATUS_ACK_WRITE;b.write(0x000f,1)
                    self.assert_reject(b,'w',STATUS_ACK_WRITE,0x000f,0)
                else:
                    b._pc=STATUS_READS[2];self.assertEqual(b.read(0x000f),0)
                    self.assert_reject(b,'w',STATUS_ACK_WRITE,0x000f,1)
                b._pc=None
                snap=b.snapshot();b.restore(snap);self.assertEqual(b.snapshot(),snap)
                self.assertEqual(b.values[0x000f],status)

    def test_new_unknown_mmio_rejected_without_state_change(self):
        b=GatewayBus(0,0,produced=True,transition_status=1)
        for pc,operation,addr,v in ((0x712f,'r',0x000e,None),
                                    (0x712f,'r',0x5008,None),
                                    (0xdae4,'w',0x7e20,0x59),
                                    (0xdae5,'w',0x7e20,0x5a),
                                    (0x714d,'w',0x000f,0),
                                    (0x7702,'w',0x346c,1),
                                    (0xc752,'r',0x346c,None)):
            with self.subTest(pc=pc,addr=addr,op=operation):
                self.assert_reject(b,operation,pc,addr,v)

    def test_profile_identity_and_invalid_observations(self):
        invalid=((2,0,True,None),(0,2,True,None),(1,0,True,1),
                 (0,0,False,1),(0,0,True,2))
        for value,signal,produced,status in invalid:
            with self.subTest(value=value,signal=signal,status=status):
                with self.assertRaises(ValueError):
                    GatewayBus(value,signal,produced=produced,transition_status=status)
        a=GatewayBus(0,0,produced=True,transition_status=1)
        b=GatewayBus(0,0,produced=True,transition_status=0)
        c=GatewayBus(0,0,produced=True)
        s=a.snapshot()
        for other in (b,c):
            with self.assertRaises(ValueError):other.restore(s)
            self.assertEqual(other.snapshot().trace,())

    def test_snapshot_tampering_is_denied(self):
        b=GatewayBus(0,0,produced=True,transition_status=1)
        b._pc=PRODUCER_WRITE;b.write(0x7e20,0x5a)
        b._pc=GATEWAY_READ;b.read(0x7e20)
        b._pc=0x712f;b.read(0x000f)
        b._pc=None;b.advance()
        good=b.snapshot()
        first,second,third=good.trace
        bads=(replace(good,sites=good.sites[:-1]),
              replace(good,sites=((0xdae5,'w',0x7e20,0x5a),)+good.sites[1:]),
              replace(good,trace=(first,replace_tuple(second,3,0),third)),
              replace(good,values=tuple((a,0x59 if a==0x7e20 else v) for a,v in good.values)),
              replace(good,profile='wrong'),
              replace(good,pending=((2,0,0x000f,1),),serial=1))
        for wrong in bads:
            with self.subTest(kind=str(wrong)[:65]):
                with self.assertRaises(ValueError):b.restore(wrong)
                self.assertEqual(b.snapshot(),good)

    def test_original_branch_and_clear_bit72_opcode_controls(self):
        self.assertEqual(TRIGGER_PREFIX,bytes.fromhex('30 72 03 02 da df'))
        self.assertEqual(PRODUCER_CODE,bytes.fromhex('90 7e 20 74 5a f0 75 68 c7 75 69 46 22'))
        self.assertEqual(PRODUCER_WRITE,PRODUCER_ENTRY+5)
        self.assertEqual(STATUS_CLEAR_BIT,0x714e)
        for regbank in range(4):
            for bit in (False,True):
                code=bytearray(0x7710)
                code[TRIGGER:TRIGGER+len(TRIGGER_PREFIX)]=TRIGGER_PREFIX
                with CpuSession(bytes(code),TRIGGER,ie_map=(),startup_latches='w2-reconnect') as cpu:
                    st=cpu.snapshot();i=bytearray(st.iram);r=bytearray(st.sfr)
                    i[0x2e]=(i[0x2e]&~4)|(4 if bit else 0)
                    r[0x50]=regbank*8
                    cpu.restore(replace(st,iram=bytes(i),sfr=bytes(r)))
                    self.assertEqual(cpu.step()['reason'],'ok')
                    self.assertEqual(cpu.pc,0x7705 if bit else 0x7708)
                    if bit:
                        self.assertEqual(cpu.step()['reason'],'ok')
                        self.assertEqual(cpu.pc,PRODUCER_ENTRY)
                code2=bytearray(0x7152)
                code2[STATUS_CLEAR_BIT:STATUS_CLEAR_BIT+2]=bytes((0xc2,0x72))
                with CpuSession(bytes(code2),STATUS_CLEAR_BIT,ie_map=(),startup_latches='w2-reconnect') as cpu:
                    st=cpu.snapshot();i=bytearray(st.iram);r=bytearray(st.sfr)
                    i[0x2e]=0xaf;r[0x50]=regbank*8
                    cpu.restore(replace(st,iram=bytes(i),sfr=bytes(r)))
                    self.assertEqual(cpu.step()['reason'],'ok')
                    self.assertEqual(cpu.state()['iram'][0x2e],0xab)
                    self.assertEqual(cpu.pc,STATUS_CLEAR_BIT+2)

    def test_status_access_contract_is_not_general_xdata(self):
        self.assertEqual(transition_allowed(0),
                         frozenset(((0x712f,'r',0x000f,0),(0x7147,'r',0x000f,0),(0x7158,'r',0x000f,0))))
        self.assertEqual(transition_allowed(1),
                         frozenset(((0x712f,'r',0x000f,1),(0x7147,'r',0x000f,1),(0x714d,'w',0x000f,1))))

def replace_tuple(t,i,v):
    arr=list(t);arr[i]=v;return tuple(arr)
