"""Opt-in ABI15 W2 C013/BAB8 startup experiment; not a physical MMIO map.

Continue from logical PC0000 without assigning PC, SP or IRAM. New peripheral
operations are constrained to observed CPU sites, addresses and values.
Uninitialized read/modify/write inputs must be explicit observations.
Historical startup and BootedService remain unchanged.
"""
import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from types import MappingProxyType
from emulator.hardware.bus import Bus, BusFault, Region
from emulator.memory.code_map import CodeMap
from emulator.memory.spi import BASELINE, parse, read_source
from emulator.runner import CpuSession
from emulator.tools.startup_probe import W2_RW, W2_WR

# CPU PC, XDATA address, actual byte written. AAF1 is a bounded byte loop.
C013_WRITES = (
    (0xc017,0x0000,0), (0xc01b,0x0004,0),
    *((0xaaf1,a,0) for a in range(0x0008,0x000c)),
    (0x744d,0x0040,0x40),(0x7450,0x0041,0),(0x7453,0x0042,1),
    (0x7456,0x0043,0),(0x745a,0x0044,0xff),(0x745f,0x0046,0),
    (0x7461,0x0047,0),(0x7465,0x004b,0),(0x746b,0x004f,0x80),
    (0x7475,0x0070,0),(0x7477,0x0071,0),
    (0xd8e3,0x0072,0x46),(0xd8e7,0x0072,0x44),
    (0xd8eb,0x0073,6),(0xd8f1,0x0074,0xff),
    (0x7482,0x0076,0),(0x7486,0x0077,0x40),
    (0x748b,0x0080,0),(0x748d,0x0081,0),
    (0xd3b7,0x0082,0x4a),(0xd3bb,0x0082,0x48),
    (0xd3bf,0x0083,0x0a),(0xd3c5,0x0084,0xff),
    (0x7498,0x0086,0),(0x749c,0x0087,0x40),
    (0xdac8,0x010c,0),(0xdacb,0x010d,0x79),
    (0xdace,0x010e,0),(0xdad0,0x010f,0),
    (0xc031,0x0108,0x20),(0xc034,0x0109,0),
    (0xc036,0x010a,0),(0xc038,0x010b,0),
)
C013_READS = ((0xd8e4,0x0072),(0xd3b8,0x0082))
BAB8_WRITES = ((0xbabd,0x5051,0x80),
               *((0xaaf1,a,0) for a in range(0x5000,0x5004)))
PREFIX_PC = 0xc017
PREFIX_STEPS = 25636

@dataclass(frozen=True)
class W2Observations:
    x0017: int | None = None
    x5056: int | None = None

    def __post_init__(self):
        if any(v is not None and (type(v) is not int or not 0<=v<=255)
               for v in (self.x0017,self.x5056)):
            raise ValueError('explicit byte observation or None required')
        if self.x5056 is not None and self.x0017 is None:
            raise ValueError('5056 observation requires preceding 0017 observation')


class W2StartupBus(Bus):
    """Existing W2 prefix plus site/value-scoped experimental byte latches.

    Use step(cpu), not bare cpu.step/run, for new peripheral sites.
    Snapshot identity includes permitted sites and selected observations.
    No dynamic permission expansion, automatic status or IRQ delivery.
    """
    def __init__(self, obs=W2Observations()):
        if not isinstance(obs,W2Observations):
            raise ValueError('explicit W2 observations required')
        self.obs=obs
        writes=list(C013_WRITES)
        reads=list(C013_READS)
        seeds={}
        if obs.x0017 is not None:
            reads.append((0xc03c,0x17))
            writes.extend(((0xc03f,0x17,obs.x0017|1),BAB8_WRITES[0]))
            seeds[0x17]=obs.x0017
        if obs.x5056 is not None:
            reads.append((0xbac1,0x5056))
            writes.append((0xbac4,0x5056,obs.x5056|2))
            writes.extend(BAB8_WRITES[1:])
            seeds[0x5056]=obs.x5056
        read_sites=frozenset(reads)
        write_sites={(pc,a):v for pc,a,v in writes}
        if len(write_sites)!=len(writes):
            raise ValueError('duplicate startup write permission')
        self._reads=MappingProxyType({(pc,a):seeds.get(a,{0x72:0x46,0x82:0x4a}.get(a)) for pc,a in reads})
        self._writes=MappingProxyType(write_sites)
        self._guarded=frozenset(a for _,a in read_sites|write_sites.keys())
        self._pc=None
        regions=(Region(0x3000,0x4fef,'W2 observed zero-loop candidate RAM'),
                 *(Region(a,a,'W2 explicit startup RMW latch') for a in W2_RW),
                 *(Region(a,a,'W2 explicit startup write-only latch',readable=False) for a in W2_WR))
        for a in sorted(self._guarded):
            r=sorted(pc for pc,addr in reads if addr==a)
            w=sorted((pc,v) for pc,addr,v in writes if addr==a)
            source=f'W2 opt-in C013/BAB8 CPU sites R={r} W={w}'
            regions+=(Region(a,a,source,reset=seeds.get(a,0),readable=bool(r)),)
        super().__init__(regions)

    def read(self,address):
        if address in self._guarded and (
                (self._pc,address) not in self._reads or
                self.values[address]!=self._reads[(self._pc,address)]):
            self.trace.append((self.tick,'read',address,None,'denied-site-value'))
            raise BusFault('W2 startup read outside observed CPU site/value')
        return super().read(address)

    def write(self,address,value):
        if address in self._guarded and self._writes.get((self._pc,address))!=value:
            self.trace.append((self.tick,'write',address,value,'denied-site-value'))
            raise BusFault('W2 startup write outside observed CPU site/value')
        return super().write(address,value)

    def inject(self, values):
        if type(values) is tuple and any(a in self._guarded for a,_ in values):
            raise ValueError('guarded W2 inputs require explicit profile observation')
        return super().inject(values)

    def schedule(self,tick,address,value):
        if address in self._guarded:
            raise ValueError('no scheduled events on guarded W2 startup latches')
        return super().schedule(tick,address,value)

    def validate(self,state):
        super().validate(state)
        if any(event[2] in self._guarded for event in state.pending):
            raise ValueError('no pending events on guarded W2 startup latches')

    def step(self,cpu):
        if cpu.bus is not self or cpu.irq is not None or self._pc is not None:
            raise ValueError('exclusive matching CPU step required')
        self._pc=cpu.pc
        try:
            return cpu.step()
        finally:
            self._pc=None

    def run(self,cpu,budget,*,stops=(),capture=False):
        if type(budget) is not int or not 1<=budget<=1000000:
            raise ValueError('bounded positive instruction budget required')
        start=self.tick; last=None; accesses=[]; calls=[]
        for _ in range(budget):
            if cpu.pc in stops:
                stop='breakpoint'
                break
            before=len(self.trace)
            last=self.step(cpu)
            if capture:
                accesses.extend((last['pc'],*t[1:]) for t in self.trace[before:])
                if last['reason']=='ok' and last['opcode'] in (0x12,0x22):
                    calls.append((last['pc'],last['next_pc'],last['opcode']))
            if last['reason']!='ok':
                stop='trap'
                break
        else:
            stop='budget'
        return {'stop':stop,'pc':cpu.pc,'steps':self.tick-start,'last':last,
                'accesses':accesses,'calls':calls}


def _verify_accesses(bus,result,obs):
    actual=[(pc,a,v) for pc,op,a,v,out in result['accesses'] if op=='write' and out=='ok' and a in bus._guarded]
    expected=list(C013_WRITES)
    if obs.x0017 is not None:
        expected.extend(((0xc03f,0x17,obs.x0017|1),BAB8_WRITES[0]))
    if obs.x5056 is not None:
        expected.append((0xbac4,0x5056,obs.x5056|2))
        expected.extend(BAB8_WRITES[1:])
    assert actual==expected
    reads=[(pc,a,v) for pc,op,a,v,out in result['accesses'] if op=='read' and out=='ok' and a in bus._guarded]
    wanted=[(0xd8e4,0x72,0x46),(0xd3b8,0x82,0x4a)]
    if obs.x0017 is not None:wanted.append((0xc03c,0x17,obs.x0017))
    if obs.x5056 is not None:wanted.append((0xbac1,0x5056,obs.x5056))
    assert reads==wanted
    # Prior RAM clear supplies zero for 35B5, not a new hardware observation.
    assert (0x746f,'read',0x35b5,0,'ok') in result['accesses']
    assert bus.values[0x72]==0x44 and bus.values[0x82]==0x48
    if obs.x0017 is not None:assert bus.values[0x17]==obs.x0017|1
    if obs.x5056 is not None:assert bus.values[0x5056]==obs.x5056|2
    return len(actual),len(reads)


def probe_case(image,bank,obs):
    bus=W2StartupBus(obs)
    with CpuSession(CodeMap.image_view(image,bank,2),bus=bus,
                    ie_map=(),startup_latches='w2') as cpu:
        prefix=bus.run(cpu,60000,stops=(PREFIX_PC,))
        assert prefix['stop']=='breakpoint' and prefix['steps']==PREFIX_STEPS
        st=cpu.state()
        assert st['sfr'][1]==0x75 and st['sfr'][0x68]==2
        initial=cpu.snapshot()
        expected=(0xc03c,0x0017,25779) if obs.x0017 is None else (
                 (0xbac1,0x5056,25788) if obs.x5056 is None else (0xd0c3,0x5023,25825))
        def finish():
            r=bus.run(cpu,1024,capture=True)
            f=r['last']
            assert r['stop']=='trap' and f['reason']=='unmodeled-xdata' and not f['write']
            assert (f['pc'],f['address'],bus.tick)==expected
            nw,nr=_verify_accesses(bus,r,obs)
            returned=(0xc040,0xc0a7,0x22) in r['calls']
            assert returned==(obs.x0017 is not None)
            assert all(t[1]!='event' for t in bus.trace)
            digest=hashlib.sha256(json.dumps(r['accesses'],separators=(',',':')).encode()).hexdigest()
            return {'steps':bus.tick,'additional_steps':r['steps'],'fault':f,
                    'guarded_writes':nw,'guarded_reads':nr,'c013_returned':returned,
                    'sp':cpu.state()['sfr'][1],'access_sha256':digest}
        row=finish();final=cpu.snapshot()
        cpu.restore(initial)
        assert finish()==row and cpu.snapshot()==final
        return row|{'bank':bank,'x0017':obs.x0017,'x5056':obs.x5056,'replay':True}


def compare(image):
    if image.digest!=BASELINE:raise ValueError('original baseline required')
    observations=(W2Observations(),W2Observations(0),W2Observations(0,0),
                  W2Observations(1,2),W2Observations(0x80,0x80),W2Observations(0xff,0xff))
    rows=[probe_case(image,b,o) for b in (0,1) for o in observations]
    assert all({k:v for k,v in a.items() if k!='bank'}==
               {k:v for k,v in b.items() if k!='bank'}
               for a,b in zip(rows[:len(observations)],rows[len(observations):]))
    return {'baseline_sha256':image.digest,'abi':15,'cases':len(rows),
            'logical_views':2,'replays':len(rows),'rows':rows,
            'hardware_validated':False,'usb_transport_proven':False,
            'scope':'continuous W2 logical reset through C013 and partial BAB8; exact-site experimental latches'}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('image',type=Path);p.add_argument('--out',type=Path,required=True)
    a=p.parse_args(argv)
    report=compare(parse(read_source(a.image),BASELINE))
    with a.out.open('x') as f:json.dump(report,f,indent=2,sort_keys=True);f.write('\n')
    print(f"W2 startup: {report['cases']} cases / {report['replays']} replays; latest strict boundary D0C3/XDATA5023")
    return 0

if __name__=='__main__':raise SystemExit(main())
