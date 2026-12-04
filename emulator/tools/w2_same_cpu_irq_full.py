"""One original native W2 CPU: reset -> EA -> synthetic vector43 -> RETI -> callback.

Unlike DIAG8x, this preserves the SAME native CPU allocation and original
state all the way from reset. The IRQ source, IE-bit2 binding and XDATA
7CE0/7CD0/7CD4/7CFC are explicitly virtual, not physical measurements.
The original LoopBus remains in charge of all prior startup/foreground sites.
"""
import argparse,itertools,json
from dataclasses import dataclass
from pathlib import Path
from emulator.tools.w2_bab8 import BASELINE,digest,verify_baseline
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.tools.w2_continuous_loop import LoopBus,LoopState
from emulator.tools.w2_boot_uart import UartBoot
from emulator.hardware.irq import IRQ,Interrupts
from emulator.hardware.bus import BusFault,integer

ISR_SITES=frozenset((
 (0x872c,'r',0x7ce0),(0x872f,'r',0x7ce0),(0x8735,'w',0x7ce0),
 (0x8739,'r',0x7cd0),(0x873d,'w',0x35b8),(0x873e,'r',0x35b8),
 (0x8745,'w',0x35b2),(0x874b,'r',0x7ce0),(0x8751,'w',0x7ce0),
 (0x8755,'r',0x7cd4),(0x8759,'w',0x35bc),(0x875a,'r',0x35bc),
 (0x8761,'r',0x35b3),(0x8764,'w',0x35b3),(0x8767,'r',0x35b3),
 (0x876a,'w',0x35b3),(0x876e,'r',0x35bc),(0x8775,'r',0x35b3),
 (0x8778,'w',0x35b3),(0x877d,'w',0x7ce0),(0x8781,'r',0x7cfc),
 (0x8784,'r',0x7cfc),(0x878a,'w',0x7cfc)
))
CALLBACK_SITES=frozenset((
 (0x7f60,'r',0x35b2),(0x7f66,'r',0x7cff),
 (0x7f70,'r',0x7cfd),(0x7f73,'w',0x7cfd),
 (0xdd26,'w',0x35b2),(0xdd2a,'w',0x35b3),
 (0x7f7b,'w',0x7034),(0xd906,'r',2)
))
EXT_SITES=ISR_SITES|CALLBACK_SITES
PRIOR=(2,0x35b2,0x35b3,0x35b8,0x35bc,0x7cff)
EXTERNAL=(0x7ce0,0x7cd0,0x7cd4,0x7cfc)
WRITE_ONLY=(0x7034,0x7cfd)

@dataclass(frozen=True)
class NativeIrqLoopState:
    base:LoopState
    active:bool
    original_seed:tuple
    values:tuple
    sites:tuple

class NativeIrqLoopBus(LoopBus):
    """Two *separate* XDATA ledgers; original boot bytes never overwritten.

    Prior-known original reset values are snapshotted at the exact later
    event boundary. A second strict ledger records only IRQ/callback sites.
    No unmodeled MMIO read, physical register behavior, injected status
    transition, or cross-component clock is assumed.
    """
    def __init__(self,raw,config,status,x2,irq_status,metadata,delta,*,
                 irq_aux=0,status_model='ordinary',aux_model='ordinary'):
        for v in (irq_status,metadata,delta,irq_aux):integer(v,255)
        if status_model not in ('ordinary','W1C') or aux_model not in ('ordinary','W1C'):
            raise ValueError('only explicit original register hypotheses admitted')
        super().__init__(raw,config,status,x2)
        self.irq_inputs=(irq_status,metadata,delta,irq_aux)
        self.status_model,self.aux_model=status_model,aux_model
        self.profile=digest((self.profile,self.irq_inputs,status_model,aux_model,
                              'native-same-cpu-virtual-status-v2'))
        self.irq_active=False
        self.original_seed=()
        self.overlay={}
        self.irq_sites=[]
    def activate(self):
        if self.irq_active or self.loop_trace is None or self.contexts_cursor!=len(self.contexts_contract):
            raise ValueError('IRQ overlay requires completed original W2 boot')
        if any(a not in self.known for a in PRIOR):
            raise ValueError('original reset prior bytes unproven')
        if self.values[0x35b2]!=0:
            raise ValueError('expected zero original 35B2 before synthetic event')
        known={a:self.values[a] for a in PRIOR}
        assert set(known)==set(PRIOR)
        extra={0x7ce0:self.irq_inputs[0],0x7cd0:self.irq_inputs[1],
               0x7cd4:self.irq_inputs[2],0x7cfc:self.irq_inputs[3],0x7034:0,0x7cfd:0}
        self.original_seed=tuple(sorted((known|extra).items()))
        self.overlay=dict(self.original_seed)
        self.irq_sites=[]
        self.irq_active=True
    def read(self,a):
        site=(self._pc,'r',a)
        if self.irq_active and site in EXT_SITES:
            if a not in self.overlay:raise BusFault('unknown IRQ virtual read address')
            v=self.overlay[a]
            self.irq_sites.append((self.tick,*site,v))
            return v
        # A nonmatching ISR source must fail closed instead of falling back
        # to an unrelated original-boot permission.
        if self.irq_active and self._pc is not None and 0x8721<=self._pc<=0x87a3:
            raise BusFault('unmodeled original ISR read')
        return super().read(a)
    def write(self,a,v):
        site=(self._pc,'w',a)
        if self.irq_active and site in EXT_SITES:
            integer(v,255)
            if a not in self.overlay:raise BusFault('unknown IRQ virtual write address')
            model=(self.status_model if a==0x7ce0 else
                   self.aux_model if a==0x7cfc else 'ordinary')
            self.overlay[a]=((self.overlay[a]&(~v&255)) if model=='W1C' else v)
            self.irq_sites.append((self.tick,*site,v))
            return
        if self.irq_active and self._pc is not None and 0x8721<=self._pc<=0x87a3:
            raise BusFault('unmodeled original ISR write')
        return super().write(a,v)
    def step(self,c):
        if not self.irq_active:return super().step(c)
        if self._pc is not None or c.bus is not self:raise ValueError('exclusive IRQ execution')
        self._pc=c.pc
        try:return c.step()
        finally:self._pc=None
    def snapshot(self):
        return NativeIrqLoopState(super().snapshot(),self.irq_active,
                 self.original_seed,tuple(sorted(self.overlay.items())),tuple(self.irq_sites))
    def validate(self,s):
        if isinstance(s,LoopState):
            return super().validate(s)
        if not isinstance(s,NativeIrqLoopState) or type(s.active) is not bool:
            raise ValueError('IRQ overlay snapshot shape')
        super().validate(s.base)
        if not s.active:
            if s.original_seed or s.values or s.sites:raise ValueError('inactive overlay has values')
            return
        if not self.irq_active or tuple(a for a,_ in s.original_seed)!=tuple(sorted(PRIOR+EXTERNAL+WRITE_ONLY)):
            raise ValueError('overlay profile/seed mismatch')
        values=dict(s.base.values)
        if any(a not in self.known or values[a]!=v for a,v in s.original_seed if a in PRIOR):
            raise ValueError('original boot seed mismatch')
        expected={0x7ce0:self.irq_inputs[0],0x7cd0:self.irq_inputs[1],
                  0x7cd4:self.irq_inputs[2],0x7cfc:self.irq_inputs[3],
                  0x7034:0,0x7cfd:0}
        # Every status value remains a virtual fixture, not a physical read.
        expected.update({a:values[a] for a in PRIOR})
        if dict(s.original_seed)!=expected:raise ValueError('synthetic status/seed mismatch')
        last=-1
        for record in s.sites:
            if type(record) is not tuple or len(record)!=5:raise ValueError('IRQ site shape')
            tick,pc,op,a,v=record
            integer(tick,s.base.tick);integer(pc,65535);integer(a,65535);integer(v,255)
            if tick<last or (pc,op,a) not in EXT_SITES:raise ValueError('invalid original IRQ site history')
            last=tick
            if op=='r':
                if expected[a]!=v:raise ValueError('wrong historical read value')
            elif op=='w':
                model=(self.status_model if a==0x7ce0 else
                       self.aux_model if a==0x7cfc else 'ordinary')
                expected[a]=((expected[a]&(~v&255)) if model=='W1C' else v)
            else:raise ValueError('wrong IRQ operation')
        if expected!=dict(s.values):raise ValueError('IRQ overlay state not caused by traced original writes')
    def restore(self,s):
        self.validate(s)
        super().restore(s.base)
        self.irq_active=s.active
        self.original_seed=s.original_seed
        self.overlay=dict(s.values)
        self.irq_sites=list(s.sites)

def one(raw,im,view,config,status,x2,irq_status,metadata,delta):
    bus=NativeIrqLoopBus(raw,config,status,x2,irq_status,metadata,delta)
    with CpuSession(CodeMap.image_view(im,view,2),bus=bus,ie_map=(),startup_latches='w2-return') as cpu:
        assert bus.run(cpu,60000,stops=(0xdcd9,))['stop']=='breakpoint'
        uart=UartBoot(cpu,bus,2)
        gates=0;ea=0
        for _ in range(26000):
            if cpu.pc==0x7cdd:
                gates+=1
                st=cpu.state()
                if gates==1:assert st['sfr'][0x28]==4 and st['iram'][0x6c:0x6e]==bytes((0x86,0x18))
                elif gates==2:
                    assert st['sfr'][0x28]==0x84 and st['iram'][0x6c:0x6e]==bytes((0x7f,0x5d))
                    break
            pc=cpu.pc;op=uart.step()
            assert op['reason']=='ok',(pc,op)
            if pc==0x8663:
                ea+=1;assert cpu.state()['sfr'][0x28]==0x84
        else:raise AssertionError('original post-boot IE gate not reached')
        assert gates==2 and ea==1
        prior=cpu.state()
        bus.activate()
        irq=Interrupts([IRQ(0x43,0,'synthetic-vector43')])
        cpu.bind_w2_postboot_irq_lab(irq)
        assert cpu.state()==prior
        irq.request('synthetic-vector43')
        initial=cpu.snapshot()
        def execute():
            events=[];reti=False
            predicted=bool(irq_status&1) and metadata==0
            stop=(0x7fa7 if predicted and not x2&16 else
                  0x7f81 if predicted else 0x7fd0)
            for _ in range(120):
                if reti and cpu.pc==stop:break
                step=bus.step(cpu)
                if step['reason']!='ok':raise AssertionError(('unqualified original IRQ operation',step))
                events.append((step['pc'],step.get('event'),cpu.pc))
                if step.get('event')=='irq-return':
                    reti=True
                    assert step['pc']==0x87a3 and cpu.pc==0x7cdd and not irq.active
            else:raise AssertionError(('native original IRQ budget exhausted',hex(cpu.pc),hex(stop)))
            assert events[0]==(0x7cdd,'irq-entry',0x43)
            assert any(x[0]==0x8721 for x in events)
            assert any(x[0]==0x7f5d for x in events)
            assert reti and cpu.pc==stop and not irq.active
            wrote=(0x8745,'w',0x35b2) in {(pc,op,a) for _,pc,op,a,_ in bus.irq_sites}
            assert wrote==predicted
            observed_d903=any(pc==0xd903 for pc,_,_ in events)
            assert observed_d903==predicted
            assert bus.overlay[0x7ce0]==0
            if predicted:assert bus.overlay[0x35b2]==0 and bus.overlay[0x7034]==0
            return {'view':view,'config':config,'status':status,'x2':x2,
                'irq_status':irq_status,'metadata':metadata,'delta':delta,
                'original_software_ie_enable_pc':'8663',
                'irq_entry':1,'original_reti':1,
                'produced_35b2':int(wrote),'executed_d903':int(observed_d903),
                'stop':f'{stop:04x}','steps':len(events),
                'original_boot_native_steps':initial.bus.base.tick,
                'mmio_sites':len(bus.irq_sites),
                'irq_trace_sha256':digest(bus.irq_sites)}
        result=execute();end=cpu.snapshot()
        cpu.restore(initial)
        assert execute()==result
        assert cpu.snapshot()==end
        return result

def compare(raw):
    im=parse(raw,BASELINE)
    cases=[one(raw,im,view,config,status,x2,irq_status,metadata,delta)
           for view,config,status,x2,irq_status,metadata,delta in
           itertools.product((0,1),(0,1),(0,3),(0,16),(0,1,16,17),(0,5),(0,3))
           if (config,status,x2) in ((0,0,0),(1,3,16))]
    assert len(cases)==64
    for i in range(len(cases)//2):
        assert {k:v for k,v in cases[i].items() if k!='view'}=={k:v for k,v in cases[i+len(cases)//2].items() if k!='view'}
    assert sum(x['irq_entry'] for x in cases)==64
    assert sum(x['original_reti'] for x in cases)==64
    return {'baseline_sha256':BASELINE,'abi':15,'cases':len(cases),
            'same_original_cpu_from_reset':True,
            'native_irq_entry_and_original_reti':64,
            'native_original_d903':sum(x['executed_d903'] for x in cases),
            'matrix_sha256':digest(cases),'rows':cases,'hardware_validated':False,
            'scope':'same original CPU allocation continuous reset, naturally IE84 software, explicit late virtual vector43 request and separate virtual ISR XDATA site ledger; no silicon event or hardware IRQ mapping.'}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('archive',type=Path);p.add_argument('--out',type=Path,required=True)
    opt=p.parse_args(argv)
    if opt.out.exists():p.error('new report required')
    d=compare(verify_baseline(opt.archive))
    with opt.out.open('x') as out:json.dump(d,out,sort_keys=True,indent=2);out.write('\n')
    print('Same original CPU from reset to RETI:',d['cases'],'cases; hash',d['matrix_sha256'])
if __name__=='__main__':main()
