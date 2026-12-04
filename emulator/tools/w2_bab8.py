"""Bounded original BAB8 continuation, ABI15 and pinned independent Phase16 VM.

All external bytes are explicit observations. No physical register definitions,
implicit readiness, device access or instruction replacement. Reference mode is
an isolated actual-call fragment, not reset-to-foreground qualification.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys
from types import MappingProxyType, ModuleType
import zipfile

BASELINE = '6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
ZIP_SHA = '81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
REFERENCE_SHA = '1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998'
VM_SHA = '814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'
RMW = ((0xd0c3,0x5023),(0xd0ce,0x5027),(0xbcbe,0x502b),
       (0xdc34,0x502f),(0xbccc,0x5033),(0xbcd7,0x5037),
       (0xdc28,0x503b),(0xbce5,0x503f))
WRITES = (
    *((0xaaf1,a,0) for a in range(0x5010,0x5014)),
    *((pc,a,v) for pc,selector,flag in (
        (0x992f,4,1),(0x993e,2,2),(0x994f,10,4),
        (0x995f,3,8),(0x9970,1,16),(0x9981,7,32))
      for pc,a,v in ((pc,0x5010,selector),(pc+5,0x5013,0),
                     (pc+(10 if pc==0x992f else 11),0x5015,flag))),
    (0xda82,0x504c,0),(0xda85,0x504d,0x79),
    (0xda88,0x504e,0),(0xda8a,0x504f,0),
    (0xbadd,0x5048,0x20),(0xbae0,0x5049,0),
    (0xbae2,0x504a,0),(0xbae4,0x504b,0),
)
# Existing BAB8 prefix, included only in independent C0A7 call oracle.
PREFIX = ((0xbabd,'write',0x5051,0x80),(0xbac1,'read',0x5056,0),
          (0xbac4,'write',0x5056,2),
          *((0xaaf1,'write',a,0) for a in range(0x5000,0x5004)),
          *((pc,'write',a,0xff) for pc,a in zip(
              (0xdb73,0xdb75,0xdb77,0xdb79),range(0x5004,0x5008))))


def contract(values, x704a=None):
    """An immutable prefix of explicitly supplied RMW bytes; no default seeds."""
    if type(values) is not tuple or len(values)>len(RMW):
        raise ValueError('explicit tuple of at most eight RMW inputs required')
    if any(type(v) is not int or not 0<=v<=255 for v in values):
        raise ValueError('RMW observations must be bytes')
    if x704a is not None and (len(values)!=len(RMW) or type(x704a) is not int or not 0<=x704a<=255):
        raise ValueError('704A requires eight earlier observations and a byte')
    events=[]; seeds={}
    for (pc,a),v in zip(RMW,values):
        seeds[a]=v
        events.extend(((pc,'read',a,v),(pc+3,'write',a,v|0x70),
                       (pc+4,'read',a,v|0x70),(pc+7,'write',a,v&0x8f)))
    if len(values)<len(RMW):
        return tuple(events),seeds,RMW[len(values)]
    events.extend((pc,'write',a,v) for pc,a,v in WRITES)
    if x704a is None:
        return tuple(events),seeds,(0xbae8,0x704a)
    seeds[0x704a]=x704a
    events.extend(((0xbae8,'read',0x704a,x704a),
                   (0xbaeb,'write',0x704a,x704a|0x20)))
    return tuple(events),seeds,None


def matrix(all_values):
    yield from ((tuple(0 for _ in range(n)),None) for n in range(9))
    for i in (range(256) if all_values else (0,1,0x80,0xff)):
        yield tuple((i+17*j)&255 for j in range(8)),i


def digest(value):
    return hashlib.sha256(json.dumps(value,separators=(',',':'),sort_keys=True).encode()).hexdigest()


def verify_baseline(path):
    if hashlib.sha256(path.read_bytes()).hexdigest()!=ZIP_SHA:
        raise ValueError('original owner ZIP hash mismatch')
    with zipfile.ZipFile(path) as z:
        if z.testzip() is not None:raise ValueError('invalid ZIP CRC')
        def member(name,size):
            entries=[x for x in z.infolist() if x.filename.rsplit('/',1)[-1]==name]
            if len(entries)!=1 or entries[0].file_size!=size:raise ValueError('invalid ZIP member')
            return z.read(entries[0])
        raw=member('orico_spi_1.bin',524288)
        if raw!=member('orico_spi_2.bin',524288) or raw[:512]!=member('orico_header.bin',512):
            raise ValueError('independent reads/header mismatch')
    if hashlib.sha256(raw).hexdigest()!=BASELINE:raise ValueError('raw baseline mismatch')
    return raw


class Boundary(Exception):
    pass


class ReferenceBus(dict):
    """Independent VM's actual accesses checked against exact ordered oracle."""
    def __init__(self,events,seeds,terminal):
        super().__init__({a:seeds.get(a,0) for _,_,a,_ in events})
        self.events=events; self.terminal=terminal; self.index=0

    def check(self,pc,op,a,v):
        if self.index==len(self.events):
            if op=='read' and self.terminal==(pc,a) and a not in self:raise Boundary(pc,a)
            raise AssertionError(('unexpected trailing access',pc,op,a))
        actual=(pc,op,a,v)
        assert actual==self.events[self.index],(self.index,actual,self.events[self.index])
        self.index+=1

    def get(self,a,default=None):
        pc=sys._getframe(1).f_locals['at']
        v=dict.get(self,a)
        self.check(pc,'read',a,v)
        return v

    def __setitem__(self,a,v):
        pc=sys._getframe(1).f_locals['at']
        self.check(pc,'write',a,v)
        dict.__setitem__(self,a,v)


def reference_class(path):
    if hashlib.sha256(path.read_bytes()).hexdigest()!=REFERENCE_SHA:
        raise ValueError('pinned Phase16 archive hash mismatch')
    with zipfile.ZipFile(path) as z:source=z.read('phase10/vm_w1.py')
    if hashlib.sha256(source).hexdigest()!=VM_SHA:raise ValueError('pinned VM hash mismatch')
    mod=ModuleType('owner_local_phase10_vm')
    exec(compile(source,'phase10/vm_w1.py','exec'),mod.__dict__)
    return mod.VM


def reference_case(vm,code,values,x704a):
    events,seeds,terminal=contract(values,x704a)
    bus=ReferenceBus(PREFIX+events,seeds,terminal)
    lab=vm(code);lab.x=bus
    try:
        stop=lab.run(0xc0a7,stop=0xc0aa,limit=1024)
    except Boundary as e:
        assert terminal==e.args
        stop=('trap',e.args[0])
    assert bus.index==len(bus.events)
    assert stop==(('stop',0xc0aa) if terminal is None else ('trap',terminal[0]))
    assert bool(lab.ret)==(terminal is not None)
    return {'stop':stop,'terminal':terminal,'access_count':bus.index,
            'access_sha256':digest(bus.events),'return_depth':len(lab.ret)}


def native_bus(values,x704a):
    # No changes to the previously qualified W2StartupBus default.
    from emulator.hardware.bus import Bus,Region
    from emulator.tools.w2_startup import W2StartupBus,W2Observations
    events,seeds,_=contract(values,x704a)
    b=W2StartupBus(W2Observations(0,0))
    reads={(pc,a):v for pc,op,a,v in events if op=='read'}
    writes={(pc,a):v for pc,op,a,v in events if op=='write'}
    new=frozenset(a for _,_,a,_ in events)
    if new & b.rules.keys():raise ValueError('continuation overlaps prior profile')
    regions=tuple(Region(a,a,f'W2 BAB8 sites R={sorted((pc,v) for (pc,k),v in reads.items() if k==a)} W={sorted((pc,v) for (pc,k),v in writes.items() if k==a)}',
                         reset=seeds.get(a,0),readable=any(k==a for _,k in reads)) for a in sorted(new))
    b._reads=MappingProxyType(dict(b._reads)|reads)
    b._writes=MappingProxyType(dict(b._writes)|writes)
    b._guarded=b._guarded|new
    Bus.__init__(b,b.regions+regions)
    return b


def native_case(image,bank,values,x704a):
    from emulator.memory.code_map import CodeMap
    from emulator.runner import CpuSession
    events,_,terminal=contract(values,x704a)
    b=native_bus(values,x704a)
    with CpuSession(CodeMap.image_view(image,bank,2),bus=b,ie_map=(),startup_latches='w2') as c:
        p=b.run(c,60000,stops=(0xd0c3,))
        assert p['stop']=='breakpoint' and p['steps']==25825
        before=c.snapshot()
        def finish():
            r=b.run(c,1024,stops=(0xc0aa,),capture=True)
            successful=tuple((pc,op,a,v) for pc,op,a,v,out in r['accesses'] if out=='ok')
            assert successful==events
            if terminal is None:
                assert r['stop']=='breakpoint' and c.pc==0xc0aa
                assert (0xbaec,0xc0aa,0x22) in r['calls']
                assert c.state()['sfr'][1]==0x73
            else:
                f=r['last'];assert r['stop']=='trap' and f['reason']=='unmodeled-xdata' and not f['write']
                assert (f['pc'],f['address'])==terminal
            if values==(0,)*8 and x704a is None:assert b.tick==25988
            assert all(t[1]!='event' for t in b.trace)
            return {'steps':b.tick,'stop':r['stop'],'pc':c.pc,'terminal':terminal,
                    'access_count':len(successful),'access_sha256':digest(successful)}
        row=finish();after=c.snapshot();c.restore(before)
        assert finish()==row and c.snapshot()==after
        return row|{'replay':True}


def negative_controls(vm,code):
    # Mutate only private in-memory test copies; never pack or write firmware.
    cases=((0xd0c5,0x70,0x60),(0xd0c9,0x8f,0x9f),
           (0x9938,0x04,0x00),(0xbaea,0x20,0x40))
    for pc,old,new in cases:
        mutant=bytearray(code);assert mutant[pc]==old;mutant[pc]=new
        try:
            reference_case(vm,bytes(mutant),(0,)*8,0)
        except AssertionError:
            continue
        raise AssertionError(('oracle accepted altered instruction',pc))
    return len(cases)


def compare(raw,vm=None,all_values=False):
    rows=[];negative=positive=mutants=0
    if vm is None:
        from emulator.memory.spi import parse
        image=parse(raw,BASELINE)
    for bank in (0,1):
        code=raw[(0x10000+0x20000*bank):(0x1df65+0x20000*bank)]
        if vm is not None:mutants+=negative_controls(vm,code)
        for values,x704a in matrix(all_values):
            row=reference_case(vm,code,values,x704a) if vm is not None else native_case(image,bank,values,x704a)
            rows.append(row)
            if x704a is None:negative+=1
            else:positive+=1
    half=len(rows)//2;assert rows[:half]==rows[half:]
    return {'baseline_sha256':BASELINE,'engine':'phase16-fragment' if vm is not None else 'ABI15-native',
            'cases':len(rows),'omitted_input_traps':negative,'completed_local_returns':positive,
            'matrix_sha256':digest(rows),'all_values':all_values,'hardware_validated':False,
            'rejected_in_memory_mutants':mutants if vm is not None else None,
            'scope':'actual local C0A7 call, not full reset' if vm is not None else 'continuous logical reset, not physical boot',
            'omitted_boundaries':[r for r in rows[:9]],'first_complete':rows[9]}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('image',type=Path);p.add_argument('--phase16',type=Path)
    p.add_argument('--all-values',action='store_true');p.add_argument('--out',required=True,type=Path)
    a=p.parse_args(argv);raw=verify_baseline(a.image)
    report=compare(raw,reference_class(a.phase16) if a.phase16 else None,a.all_values)
    with a.out.open('x') as f:json.dump(report,f,indent=2,sort_keys=True);f.write('\n')
    print(report['engine'],report['cases'],report['omitted_input_traps'],report['completed_local_returns'])
    return 0

if __name__=='__main__':raise SystemExit(main())
