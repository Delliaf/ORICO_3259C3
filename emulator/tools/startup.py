"""Original reset-to-startup experiment, explicit and fail-closed.

No physical reset mapping is asserted. Raw original configuration is only
delivered as a separately selected external transfer observation, after
the original code has written the candidate destination/length. UART
completion uses explicit instruction ticks, never hardware seconds.
"""
from dataclasses import dataclass,replace
from emulator.hardware.bus import Bus,Region
from emulator.memory.spi import BASELINE,parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession

# All addresses in this fixture are ordinary byte-latch hypotheses, not a
# physical register map. No unmapped read/write is admitted automatically.
W1_RESET_WRITES=(0xf0f4,0xf1f4,0xf2f4,0xf3f4)
W1_BOOT_BYTES=(
    0xfc3d,0xfc04,0xfc05,0xfb20,0xfa12,0xfa02,0xfa0a,0xfa0b,0xfa10,
    *range(0xfcd0,0xfcd5),0xfb12,0xfb02,0xfb0f,0xfb0d,0xfb10,
    0xfc08,0xfc09,0xfc0a,0xfc0c,0xfc0d,0xfc0e,0xfc0f,0xfc06,0xfc84,0xfc85,
    0xfb03,0xfb08,0xfa06,0xfa13,0xfc8a,
    0xfb0b,0xfb0c,0xfb0a,0xfb0e,0xfb13,0xfb07,0xfb01,0xfb09,0xfb11,
    0xfa09,0xfa11,0xfa12,0xfa13,0xfa0e,0xfa0c,0xfa0d,0xfa85,
    0xfa80,0xfa81,0xfa82,0xfa83,0xfa00,0xfa01,0xfa07,
    0xf800,0xf900,0xf700,0xf041,0xf141,0xf047,0xf147,
    0xff71,0xff7c,0xffe0,0xffe1,0xffe4,0xffe5,0xffe6,0xffe8,0xffe9,0xffea,
    0xfd40,0xfd45,0xfd13,0xfd02,0xfd0f,0xfc8b,0xfd05,0xf33b,
    0xf200,0xf201,0xf247,0xf241,0xf69d,0xf69f,
)
# UART bytes are not retained in published reports; they can be inspected
# locally in a private trace if needed. Only DIAG-backed W1b0 TX sites.
TX_PC=frozenset((0x9cfe,0x9d0e,0xad19,0xa95e))
CONFIG_PC=0x629d
LOOP=0x93c3

@dataclass(frozen=True)
class BootObservations:
    mode: int = 2
    variant: int = 0x60
    fb20: int = 0
    fbff: int = 3
    fa_a6: int = 0
    fa_b3: int = 0
    config: str = 'none'  # none / original-page
    uart_ticks: int | None = None

    def __post_init__(self):
        if any(type(v) is not int or not 0<=v<=255 for v in (self.mode,self.variant,self.fb20,self.fbff,self.fa_a6,self.fa_b3)):
            raise ValueError('explicit byte observations required')
        if self.config not in ('none','original-page'):
            raise ValueError('explicit configuration transfer mode required')
        if self.uart_ticks is not None and (type(self.uart_ticks) is not int or not 1<=self.uart_ticks<=1000):
            raise ValueError('explicit positive UART completion ticks required')

def w1_regions(obs):
    if not isinstance(obs,BootObservations):raise ValueError('explicit boot observations required')
    return (Region(0xd000,0xefff,'W1 observed zero-loop candidate RAM'),
            *(Region(a,a,'W1 reset write-only latch',readable=False) for a in W1_RESET_WRITES),
            Region(0xfc02,0xfc02,'mode observation and original writes',reset=obs.mode),
            Region(0xfc03,0xfc03,'variant observation',reset=obs.variant,write_mask=0),
            Region(0xfbff,0xfbff,'configuration selector observation',reset=obs.fbff,write_mask=0),
            Region(0xfcd6,0xfcd6,'explicit startup observation',write_mask=0),
            Region(0xfaa6,0xfaa6,'explicit check observation',reset=obs.fa_a6,write_mask=0),
            Region(0xfab3,0xfab3,'explicit check observation',reset=obs.fa_b3,write_mask=0),
            Region(0xfb00,0xfb00,'pad write-only latch',readable=False),
            Region(0xfa0f,0xfa0f,'pad write-only latch',readable=False),
            *(Region(a,a,'explicit startup byte latch',reset=obs.fb20 if a==0xfb20 else 0)
              for a in sorted(set(W1_BOOT_BYTES))))

@dataclass(frozen=True)
class BootState:
    identity: tuple
    cpu: object
    pending_tx: int | None
    transferred: bool
    events: tuple
    instructions: int

class W1Boot:
    def __init__(self,raw,obs,*,extra_regions=(),service_route=None):
        image=parse(raw,BASELINE)
        if not isinstance(obs,BootObservations):raise ValueError('explicit boot observations required')
        if type(extra_regions) is not tuple or any(not isinstance(r,Region) for r in extra_regions):
            raise ValueError('immutable explicit startup regions required')
        self.obs=obs;self.image=image;self.config=raw[0x400:0x600]
        # Extend only with explicitly listed non-overlapping service regions.
        # Boot-cleared RAM is already mapped. Exact common length latches
        # are shared; conflicting non-RAM maps fail closed.
        base=w1_regions(obs);mapped=Bus(base)
        extras=[]
        for r in extra_regions:
            present=[a in mapped.rules for a in range(r.start,r.end+1)]
            if all(present):
                if not (0xd000<=r.start<=r.end<=0xefff or all((mapped.rules[a].reset,mapped.rules[a].readable,mapped.rules[a].write_mask)==(r.reset,r.readable,r.write_mask) for a in range(r.start,r.end+1))):
                    raise ValueError('conflicting startup/service region')
            elif any(present):raise ValueError('partial startup/service overlap')
            else:extras.append(r)
        self.bus=Bus(base+tuple(extras))
        kw=dict(service_readback=0xbb)
        if service_route is not None:
            from emulator.tools.queue_probe import ROUTES
            if service_route not in ROUTES:raise ValueError('explicit service route required')
            copy,response,*_=service_route
            kw=dict(service_readback=response.final_sfr,taskfile_latch=copy.sfr,
                    service_integrity=True,service_gate=True,service_deferred=True,service_event=True)
        self.cpu=CpuSession(CodeMap.image_view(image,0,1),bus=self.bus,ie_map=(),
                            startup_latches='w1b0',service_queue=True,service_dispatch=True,**kw)
        self.pending_tx=None;self.transferred=False;self.events=[];self.instructions=0
        self.identity=(image.digest,obs,tuple(extra_regions),service_route)
    def close(self):self.cpu.close()
    def __enter__(self):return self
    def __exit__(self,*args):self.close()
    def snapshot(self):
        return BootState(self.identity,self.cpu.snapshot(),self.pending_tx,self.transferred,tuple(self.events),self.instructions)
    def restore(self,s):
        if not isinstance(s,BootState) or s.identity!=self.identity:
            raise ValueError('startup snapshot identity mismatch')
        if type(s.instructions) is not int or s.instructions<0 or type(s.transferred) is not bool or type(s.events) is not tuple or (s.pending_tx is not None and (type(s.pending_tx) is not int or s.pending_tx<s.instructions)):
            raise ValueError('invalid startup snapshot')
        if s.cpu.bus is None or s.cpu.bus.tick!=s.instructions:
            raise ValueError('startup CPU and instruction clock mismatch')
        self.cpu.restore(s.cpu);self.pending_tx=s.pending_tx;self.transferred=s.transferred
        self.events=list(s.events);self.instructions=s.instructions
    def _observe_sfr(self,address,value):
        s=self.cpu.snapshot();r=bytearray(s.sfr);r[address-128]=value
        self.cpu.restore(replace(s,sfr=bytes(r)))
    def step(self):
        c=self.cpu;b=self.bus;pc=c.pc
        if self.pending_tx is not None and self.instructions>=self.pending_tx:
            st=c.state()['sfr']
            self._observe_sfr(0x98,st[0x18]|2)
            self.events.append(('uart-complete',self.instructions,pc))
            self.pending_tx=None
        if pc==CONFIG_PC and self.obs.config=='original-page' and not self.transferred:
            st=c.state()['sfr']
            if st[0x7c:0x7e]!=bytes((3,0xe8)) or (b.values[0xfc84],b.values[0xfc85])!=(0,2):
                raise RuntimeError('configuration transfer setup mismatch')
            # The physical SPI/transfer controller is not reconstructed.
            # Explicitly deliver the *verified original* configuration page.
            b.inject(tuple((0xe800+i,v) for i,v in enumerate(self.config)))
            self._observe_sfr(0xfe,1)
            self.transferred=True
            self.events.append(('config-page',self.instructions,pc,0x400,512))
        r=c.step()
        if r['reason']=='ok' and r.get('event')!='irq-entry':
            self.instructions+=1
            if pc in TX_PC:
                if self.pending_tx is not None:raise RuntimeError('overlapping candidate UART transmission')
                self.events.append(('uart-tx',self.instructions,pc))
                if self.obs.uart_ticks is not None:self.pending_tx=self.instructions+self.obs.uart_ticks
        return r
    def run(self,budget=100000,*,stops=(LOOP,)):
        if type(budget) is not int or not 1<=budget<=1000000:raise ValueError('bounded instruction budget required')
        start=self.instructions;last=None
        for _ in range(budget):
            if self.cpu.pc in stops:
                return {'stop':'breakpoint','steps':self.instructions-start,'pc':self.cpu.pc,'last':last}
            last=self.step()
            if last['reason']!='ok':
                return {'stop':'trap','steps':self.instructions-start,'pc':self.cpu.pc,'last':last}
        return {'stop':'budget','steps':self.instructions-start,'pc':self.cpu.pc,'last':last}
