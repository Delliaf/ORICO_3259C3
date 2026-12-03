"""Bounded owner-local original standby arithmetic and gate replay.
No device access, full CPU emulation, firmware generation or taskfile execution.
Stop before standby scheduling. All inputs are synthetic state observations.
"""
import argparse
import hashlib
import json
from pathlib import Path

BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
MASK=0xffffffff


def require(ok, msg):
    if not ok: raise ValueError(msg)


class Timer:
    """Closed instruction subset of reviewed original timer / rearm routines."""
    def __init__(self,code,threshold,count=0,enable=True,armed=True,link=True,latch=0,busy=False):
        self.code=code;self.d={0xf0:0};self.r=[0]*8
        self.bits={0x1a:enable,0x1b:armed,0x10:busy}
        self.x={0x0002:16*int(link),0x7e24:latch}
        self.x.update(zip(range(0x4c6e,0x4c72),threshold.to_bytes(4,'big')))
        self.d.update(zip(range(0x3c,0x40),count.to_bytes(4,'big')))
        self.a=self.c=self.dp=0;self.steps=0
    @property
    def count(self):return int.from_bytes(bytes(self.d[k] for k in range(0x3c,0x40)),'big')
    def tick(self):return self.run(0x6a99)
    def run(self,entry):
        require(entry in (0x6a99,0xd912,0xd921),'unsupported entry')
        pc=entry;ret=None;c=self.code
        for _ in range(160):
            if pc==0x6b37:return 'common_tail'
            if pc==0x6b0b:return 'expiry_boundary'
            require((0x6a99<=pc<0x6b0b) or (0x5a32<=pc<=0x5a42) or (0xd912<=pc<=0xd930),'outside reviewed slice')
            self.steps+=1;op=c[pc];pc+=1
            def b():
                nonlocal pc
                v=c[pc];pc+=1;return v
            def rel():
                v=b();return v-256 if v>=128 else v
            def ar(v):self.a=v&255;self.c=int(v<0 or v>255)
            if op in (0x20,0x30):
                k=b();o=rel();v=bool(self.a&16) if k==0xe4 else self.bits[k]
                if v==(op==0x20):pc+=o
            elif op in (0x40,0x60,0x80):
                o=rel()
                if op==0x80 or (op==0x40 and self.c) or (op==0x60 and self.a==0):pc+=o
            elif op==2:pc=(b()<<8)|b()
            elif op==0x90:self.dp=(b()<<8)|b()
            elif op==0xe0:self.a=self.x[self.dp]
            elif op==0xf0:
                require(self.dp==0x7e24,'unexpected local write');self.x[self.dp]=self.a
            elif op==0xa3:self.dp+=1
            elif op==0x04:self.a=(self.a+1)&255
            elif op==0xe4:self.a=0
            elif op==0xc3:self.c=0
            elif op==0x25:ar(self.a+self.d[b()])
            elif op==0x35:ar(self.a+self.d[b()]+self.c)
            elif op==0x24:ar(self.a+b())
            elif op==0x34:ar(self.a+b()+self.c)
            elif op==0xe5:self.a=self.d[b()]
            elif op==0xf5:
                k=b();require(k in self.d,'unexpected local direct write');self.d[k]=self.a
            elif 0xf8<=op<=0xff:self.r[op&7]=self.a
            elif 0xe8<=op<=0xef:self.a=self.r[op&7]
            elif 0xa8<=op<=0xaf:self.r[op&7]=self.d[b()]
            elif 0x98<=op<=0x9f:ar(self.a-self.r[op&7]-self.c)
            elif op==0x42:
                k=b();require(k==0xf0,'unexpected OR target');self.d[k]|=self.a
            elif op==0x45:self.a|=self.d[b()]
            elif op==0x12:
                dest=(b()<<8)|b();require(dest==0x5a32 and ret is None,'unexpected call');ret=pc;pc=dest
            elif op==0x22:
                if ret is None:return 'returned'
                pc,ret=ret,None
            elif op in (0xd2,0xc2):
                k=b();require(k==0x1b,'unexpected bit write');self.bits[k]=op==0xd2
            else:raise ValueError(f'unsupported reviewed opcode {op:02x}')
        raise ValueError('instruction budget')


def inspect(image):
    require(len(image)==524288 and hashlib.sha256(image).hexdigest()==BASE,'exact baseline required')
    out=[]
    for base in (0x10000,0x30000):
        c=image[base:base+65536];runs=0;steps=0;cases={}
        def expect(t,result,count,latch):
            nonlocal runs,steps
            old=t.steps;actual=t.tick();runs+=1;steps+=t.steps-old
            require((actual,t.count,t.x[0x7e24])==(result,count,latch),'original transition differs from independent expectation')
        # A long run without a new latch observation cannot advance the counter.
        t=Timer(c,6000)
        expect(t,'common_tail',1,1)
        for _ in range(64):expect(t,'common_tail',1,1)
        cases['retained_latch_turns']=65
        # Observe a synthetic clear before each turn, not an actual hardware event.
        for limit in (6000,18000):
            t=Timer(c,limit)
            for i in range(1,limit+1):
                t.x[0x7e24]=0
                expect(t,'common_tail' if i<limit else 'expiry_boundary',i,1)
            cases[f'clear_before_each_turn_{limit}']=limit
        # Paused logical gates preserve elapsed counter. Resume from prior value.
        for gate in ('enable','armed','link','latch'):
            t=Timer(c,4,count=2)
            if gate=='enable':t.bits[0x1a]=False
            if gate=='armed':t.bits[0x1b]=False
            if gate=='link':t.x[0x0002]=0
            if gate=='latch':t.x[0x7e24]=1
            for _ in range(8):expect(t,'common_tail',2,int(gate=='latch'))
            t.bits[0x1a]=t.bits[0x1b]=True;t.x[0x0002]=16;t.x[0x7e24]=0
            expect(t,'common_tail',3,1);t.x[0x7e24]=0
            expect(t,'expiry_boundary',4,1)
        cases['gate_pause_resume']=40
        # Busy expiration explicitly rolls counter back and clears latch each turn.
        t=Timer(c,6000,count=5999,busy=True)
        for _ in range(64):expect(t,'common_tail',5999,0)
        t.bits[0x10]=False;expect(t,'expiry_boundary',6000,1)
        cases['busy_deferral_then_expiry']=65
        # Busy is consulted at expiry, not a general pause for elapsed count.
        t=Timer(c,4,busy=True)
        for i in range(1,4):
            t.x[0x7e24]=0;expect(t,'common_tail',i,1)
        t.x[0x7e24]=0;expect(t,'common_tail',3,0)
        t.bits[0x10]=False;expect(t,'expiry_boundary',4,1)
        cases['busy_before_threshold']=5
        # Explicit helper entry is not an autonomous firmware transition.
        # Rearm resets elapsed count, but does not itself release a held latch.
        t=Timer(c,2,count=1,armed=False,latch=1)
        old=t.steps;require(t.run(0xd912)=='returned','rearm return');steps+=t.steps-old
        require(t.count==0 and t.bits[0x1b] and t.x[0x7e24]==1,'rearm state')
        expect(t,'common_tail',0,1)
        t.x[0x7e24]=0;expect(t,'common_tail',1,1)
        t.x[0x7e24]=0;expect(t,'expiry_boundary',2,1)
        cases['rearm_held_latch']=3
        for count,threshold in ((MASK,1),(MASK,0),(MASK-1,MASK),(0,0)):
            t=Timer(c,threshold,count=count);n=(count+1)&MASK
            expect(t,'expiry_boundary' if n>=threshold else 'common_tail',n,1)
        cases['wrap_and_zero_threshold']=4
        # Rearm/disarm helpers reset counter only when their shared enable bit is set.
        # No claim that these helpers are autonomously entered.
        resets=0
        for entry in (0xd912,0xd921):
            for enabled in (False,True):
                for latch in (0,1):
                    for armed in (False,True):
                        t=Timer(c,6000,count=123,enable=enabled,armed=armed,latch=latch)
                        old=t.steps;require(t.run(entry)=='returned','helper return');steps+=t.steps-old
                        require(t.count==(0 if enabled else 123) and t.bits[0x1b]==((entry==0xd912) if enabled else armed)
                                and t.x[0x7e24]==latch,'helper state mismatch');resets+=1
        out.append({'ticks':runs,'helper_calls':resets+1,'original_instructions':steps,'cases':cases})
    require(out[0]==out[1],'logical views disagree')
    return {'baseline_sha256':BASE,'banks':2,'per_bank':out[0],
            'scope':'original closed timer instruction subset, synthetic inputs, expiry boundary only',
            'wall_clock_tick_rate_proven':False,'actual_mmio_semantics_proven':False,
            'physical_standby_proven':False,'no_hardware_io':True,'live_authorized':False}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('baseline',type=Path);a=p.parse_args()
    require(a.baseline.is_file() and a.baseline.stat().st_size==524288,'exact image size required')
    print(json.dumps(inspect(a.baseline.read_bytes()),sort_keys=True,indent=2))
