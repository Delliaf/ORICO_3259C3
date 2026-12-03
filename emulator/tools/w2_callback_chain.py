"""Original W2 callback pointer writer -> 5AE6 dispatcher -> reconnect chain.

Strict finite synthetic scheduling fixture: original CODE and IRAM setters,
no inferred scheduling event or IRQ.  Two consecutive *manually selected*
7CCF dispatcher slices preserve native CPU/IRAM/SFR/XDATA state.
The optional original DE40 producer permits a bounded third nested
6A76 -> 5AE6 -> DF58 RET; without it we stop at 6A76.  No physical-device access.
"""
import argparse
from dataclasses import dataclass,replace
import itertools,json
from pathlib import Path
from emulator.hardware.bus import Bus,BusState,BusFault,Region
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest

PRODUCERS=(0x4a48,0xb8c9,0xc75d,0xc787,0xce04,0xdd89)
SETTER=bytes.fromhex('75 68 d2 75 69 db')
TAIL_RET=bytes.fromhex('22')
TAIL_UART=bytes.fromhex('7f 6c 02 dc d9')
NESTED_SETTER=bytes.fromhex('c2 0c 75 58 df 75 59 58 22')
NESTED_RET=0xdf58
DISPATCH=0x7ccf
RETURN=0x7cdd
JUMP=0x5aeb
CHAIN=(0xd2db,0xbb21,0x6a76)
# pc,operation,address,exact value; only explicit DIAG8o synthetic
# external XDATA values are used. No generic read/write bank exists.
ACCESS=frozenset(((0xbb2e,'r',0,0),(0xbb2e,'r',0,2),
                  (0xbb37,'w',0x7203,0x80),
                  (0xdd34,'w',0x7071,2),(0xddd2,'w',0x7071,0)))

@dataclass(frozen=True)
class ChainState(BusState):
    sites:tuple

class ChainBus(Bus):
    def __init__(self,signal):
        if type(signal) is not int or signal not in (0,1):raise ValueError('reviewed signal required')
        super().__init__((Region(0,0,'explicit observation at BB2E',reset=signal*2,write_mask=0),
                          Region(0x7071,0x7071,'bounded original reconnect write',reset=0x55,readable=False),
                          Region(0x7203,0x7203,'bounded original reconnect write',reset=0x55,readable=False)))
        self.profile=digest((self.profile,sorted(ACCESS),'reconnect-callback-chain-v1'))
        self.sites=[];self._pc=None

    def _checked(self,op,a,v):
        item=(self._pc,op,a,v)
        if self._pc is None or item not in ACCESS:
            raise BusFault('original site, opcode, address or value not qualified')
        self.sites.append(item)

    def read(self,a):
        v=self.values.get(a)
        self._checked('r',a,v)
        return super().read(a)

    def write(self,a,v):
        self._checked('w',a,v)
        return super().write(a,v)

    def inject(self,values):raise ValueError('no external event admission')

    def schedule(self,tick,a,v):raise ValueError('no virtual event schedule')

    def step(self,c):
        if c.bus is not self or self._pc is not None:raise ValueError('exclusive matching CPU required')
        self._pc=c.pc
        try:f=c.step()
        finally:self._pc=None
        if f['reason']=='ok':self.advance()
        return f

    def snapshot(self):
        return ChainState(**vars(super().snapshot()),sites=tuple(self.sites))

    def validate(self,s):
        super().validate(s)
        if not isinstance(s,ChainState) or len(s.trace)!=len(s.sites) or s.pending or s.serial:
            raise ValueError('invalid callback chain trace')
        values={a:r.reset for a,r in self.rules.items()}
        prior=-1
        for site,(tick,operation,a,v,out) in zip(s.sites,s.trace):
            if type(site) is not tuple or len(site)!=4 or site not in ACCESS or type(tick) is not int or not prior<=tick<=s.tick:
                raise ValueError('unqualified callback chain site')
            prior=tick
            pc,op,addr,value=site
            if (addr,'read' if op=='r' else 'write',value,'ok')!=(a,operation,v,out):
                raise ValueError('callback access/trace mismatch')
            if op=='r':
                if values[a]!=v:raise ValueError('callback read mismatch')
            else:values[a]=v
        if values!=dict(s.values):raise ValueError('callback overlay/trace mismatch')

    def restore(self,s):
        self.validate(s)
        super().restore(s)
        self.sites=list(s.sites)

def run_case(image,bank,producer,rb,mode,signal,initial,nested=False):
    if type(nested) is not bool:raise ValueError('explicit nested selection required')
    code=image.code(bank,2)
    if code[producer:producer+len(SETTER)]!=SETTER or code[producer+6:producer+7] not in (TAIL_RET,TAIL_UART[:1]):
        raise AssertionError(('original source no longer matches pinned producer',hex(producer)))
    if nested and (code[0xde40:0xde49]!=NESTED_SETTER or code[NESTED_RET]!=0x22):
        raise AssertionError('original nested setter or RET target changed')
    bus=ChainBus(signal)
    with CpuSession(CodeMap.image_view(image,bank,2),0xde40 if nested else producer,bus=bus,ie_map=(),
                    startup_latches='w2-reconnect') as cpu:
        s=cpu.snapshot()
        i=bytearray(s.iram);r=bytearray(s.sfr)
        # Explicit independent caller sentinel and register bank; initial
        # callback pair is deliberately overwritten by original MOVs.
        i[0x68:0x6a]=bytes((0,0)) if initial==0 else bytes((0xde,0xad))
        i[0x70:0x72]=bytes((0xff,0xff))
        i[0x20]=mode
        if nested:i[0x21]|=0x10
        r[1]=0x71;r[0x18]=0x52;r[0x50]=rb*8
        cpu.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
        uart=0
        def upto(target,budget=128):
            nonlocal uart
            seq=[];jumps=[]
            for _ in range(budget):
                if cpu.pc==target:return seq,jumps
                if cpu.pc==0xdcd9:
                    s=cpu.snapshot();r=bytearray(s.sfr)
                    r[0x18]|=2
                    cpu.restore(replace(s,sfr=bytes(r)))
                    uart+=1
                f=bus.step(cpu)
                if f['reason']!='ok':raise AssertionError(('unqualified original boundary',f,hex(target)))
                seq.append(f['pc'])
                if f['pc']==JUMP:
                    assert f['opcode']==0x73
                    jumps.append(cpu.pc)
            raise AssertionError(('bounded callback exceeded',hex(target),hex(cpu.pc)))
        if nested:
            nested_setter,jumps=upto(0xffff,12)
            assert nested_setter==[0xde40,0xde42,0xde45,0xde48] and not jumps
            st=cpu.state()
            assert st['sfr'][1]==0x6f and st['iram'][0x58:0x5a]==bytes((0xdf,0x58))
            assert not (st['iram'][0x21]&0x10)
            s=cpu.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
            i[0x70:0x72]=bytes((0xff,0xff));r[1]=0x71
            cpu.restore(replace(s,pc=producer,iram=bytes(i),sfr=bytes(r)))
        setter,jumps=upto(0xffff,48)
        assert setter[:3]==[producer,producer+3,producer+6] and not jumps
        if code[producer+6:producer+7]==TAIL_UART[:1]:
            assert code[producer+6:producer+11]==TAIL_UART and setter[3]==producer+8
        else:assert setter==[producer,producer+3,producer+6]
        assert cpu.state()['sfr'][1]==0x6f and cpu.state()['iram'][0x68:0x6a]==bytes((0xd2,0xdb))
        started=cpu.snapshot()
        def execute():
            nonlocal uart
            seqs=[];branches=[];boundary=[]
            uart_start=uart
            for index in (0,1):
                s=cpu.snapshot()
                assert cpu.state()['sfr'][1]==0x6f
                cpu.restore(replace(s,pc=DISPATCH))
                seq,jump=upto(RETURN,96)
                assert jump==[CHAIN[index]] and seq[0]==DISPATCH and JUMP in seq
                assert cpu.state()['sfr'][1]==0x6f
                assert cpu.state()['iram'][0x68:0x6a]==CHAIN[index+1].to_bytes(2,'big')
                seqs.append(seq)
                branches.append((hex(CHAIN[index]),len(seq)))
                if index==0:assert not bus.sites
                else:
                    expected=((0xbb2e,'r',0,signal*2),(0xbb37,'w',0x7203,0x80),
                              (0xdd34,'w',0x7071,2)) if mode==0 else ((0xddd2,'w',0x7071,0),)
                    # Original BB21 signal branch may skip optional writes.
                    if signal:
                        expected=tuple(t for t in expected if t[0] not in (0xbb37,))
                    assert tuple(bus.sites)==expected, (mode,signal,bus.sites,expected)
            # The third 6A76 callback is entered only with an actual original
            # DE40-produced 58/59 pointer. Without that producer the trampoline
            # would jump to unqualified CODE zero; stop before its body.
            s=cpu.snapshot();cpu.restore(replace(s,pc=DISPATCH))
            seq,jump=upto(0x6a83 if nested else CHAIN[2],32)
            expected_jumps=[CHAIN[2],0xdf58] if nested else [CHAIN[2]]
            assert jump==expected_jumps and cpu.state()['sfr'][1]==0x71
            assert cpu.state()['iram'][0x68:0x6a]==CHAIN[2].to_bytes(2,'big')
            if nested:
                assert cpu.state()['iram'][0x56:0x58]==bytes((0xdf,0x58))
                assert seq[-1]==0xdf58 and not (cpu.state()['iram'][0x21]&0x10)
            assert uart-uart_start>=1
            return {'branches':branches,'frontier':hex(cpu.pc),'uart':uart-uart_start,
                    'nested_de40_df58':nested,'sites':tuple(bus.sites),
                    'steps':tuple(map(len,seqs)),'frontier_steps':len(seq)}
        before=(cpu.snapshot(),bus.snapshot(),uart)
        result=execute()
        end=(cpu.snapshot(),bus.snapshot(),uart)
        cpu.restore(before[0]);bus.restore(before[1]);uart=before[2]
        assert execute()==result
        assert (cpu.snapshot(),bus.snapshot(),uart)==end
        return {'producer':hex(producer),'register_bank':rb,'mode':mode,'signal':signal,
                'initial':initial,'nested':nested,'producer_tail':'uart' if code[producer+6]==0x7f else 'ret','result':result}

def boot_provenance(raw,image,bank,config,status,x2):
    """Observation-only actual original reset/foreground; no new events.

    Independent from synthetic producer/dispatch case construction.
    The existing complete-boot XDATA fixture remains the only input model.
    """
    from collections import Counter
    from emulator.tools.w2_continuous_loop import LoopBus
    from emulator.tools.w2_boot_uart import UartBoot
    bus=LoopBus(raw,config,status,x2)
    sites=PRODUCERS+(0xd2db,0xbb21,0x6a76,0x5aeb)
    visits=Counter();calls=Counter();roots=0;uart=None
    with CpuSession(CodeMap.image_view(image,bank,2),bus=bus,ie_map=(),
                    startup_latches='w2-return') as cpu:
        for _ in range(60000):
            if cpu.pc==0x7c6f:
                roots+=1
                if roots==65:break
            if cpu.pc==0xdcd9 and uart is None:
                uart=UartBoot(cpu,bus,2)
            pc=cpu.pc
            f=bus.step(cpu) if uart is None else uart.step()
            if f['reason']!='ok':raise AssertionError(('actual boot/foreground boundary',f))
            if pc in sites:visits[hex(pc)]+=1
            if pc==0x5aeb:calls[hex(cpu.pc)]+=1
        else:raise AssertionError('boot/foreground budget exhausted')
        assert roots==65
        actual={hex(pc):visits[hex(pc)] for pc in sites}
        assert actual['0x5aeb']==sum(calls.values())
        assert not any(visits[pc] for pc in PRODUCERS+CHAIN)
        assert calls==Counter({'0xc6ac':64,'0x8618':1,'0x7f5d':63})
        return {'config':config,'status':status,'x2':x2,
                'roots':roots,'retired_instructions':bus.tick,
                'producer_hits':{hex(pc):visits[hex(pc)] for pc in PRODUCERS},
                'observed_reconnect_entries':{hex(pc):visits[hex(pc)] for pc in CHAIN},
                'computed_targets':dict(sorted(calls.items())),
                'trace_sha256':digest(bus.trace),'uart_sha256':digest(uart.events)}

def compare(raw):
    image=parse(raw,BASELINE)
    rows=[]
    for nested,bank,producer,rb,mode,signal,initial in itertools.product(
            (False,True),(0,1),PRODUCERS,range(4),(0,1),(0,1),(0,1)):
        rows.append((bank,run_case(image,bank,producer,rb,mode,signal,initial,nested)))
    n=len(rows)//4
    for start in (0,2*n):
        assert [row for _,row in rows[start:start+n]]==[row for _,row in rows[start+n:start+2*n]]
    assert len(rows)==768
    selected=((0,0,0),(1,3,16))
    boot=[[boot_provenance(raw,image,bank,*case) for case in selected] for bank in (0,1)]
    assert boot[0]==boot[1]
    return {'baseline_sha256':BASELINE,'abi':15,'case_count':len(rows),
            'producers':list(map(hex,PRODUCERS)),'first_callback':'0xD2DB',
            'second_callback':'0xBB21','unseeded_third_frontier':'0x6A76',
            'nested_setter':'0xDE40','nested_target':'0xDF58',
            'nested_callback_cases':len(rows)//2,
            'replays':len(rows),'total_first_two_callbacks':len(rows)*2,
            'total_observed_third_destinations':len(rows),
            'total_executed_nested_df58':len(rows)//2,
            'matrix_sha256':digest(rows),'natural_boot_cases':4,
            'natural_boot':boot[0],
            'natural_boot_matrix_sha256':digest(boot),'hardware_validated':False,
            'scope':'original writer suffix plus optional DE40, computed 5AE6 dispatcher, two handlers and optional nested DF58 RET; manual caller slices and synthetic UART TI observation, not natural scheduling'}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('image',type=Path);p.add_argument('--out',required=True,type=Path);a=p.parse_args(argv)
    if a.out.exists():p.error('new report required')
    d=compare(verify_baseline(a.image))
    with a.out.open('x') as out:json.dump(d,out,indent=2,sort_keys=True);out.write('\n')
    print('W2 callback chain',d['case_count'],'cases,',d['total_first_two_callbacks'],'handlers; nested DF58',d['total_executed_nested_df58'])
    print('Natural original boot sample:',d['natural_boot'])
if __name__=='__main__':main()
