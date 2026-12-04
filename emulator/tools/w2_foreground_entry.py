"""Opt-in original W2 entry to foreground 240B, no physical readback inference."""
import argparse
import json
from pathlib import Path
from types import MappingProxyType
from emulator.hardware.bus import Bus,Region
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest
from emulator.tools.w2_c09b import make_bus as prior_bus

# Explicit hypothesis: these three prior original writes read back unchanged.
PRIOR_WRITES=((0xdc7b,0x7054,255),(0xdc7d,0x7055,255),(0xdc7f,0x7056,255))
READBACK=(
 (0xc871,'read',0x7054,255),(0xc874,'write',0x7054,251),
 (0xc876,'read',0x7055,255),(0xc879,'write',0x7055,95),
 (0xc87b,'read',0x7056,255),(0xc87e,'write',0x7056,255),
 (0xc87f,'read',0x7056,255),(0xc882,'write',0x7056,251),
)
INPUTS=((0xc886,0x7059),(0xc88d,0x7058),(0xd591,0x4ff9),(0xd597,0x705a))

def contract(readback=False,inputs=()):
    if type(readback) is not bool or type(inputs) is not tuple or len(inputs)>4:
        raise ValueError('explicit readback selection and prefix tuple required')
    if any(type(v) is not int or not 0<=v<=255 for v in inputs) or (inputs and not readback):
        raise ValueError('explicit input bytes require readback hypothesis')
    if not readback:return (),{},(0xc871,0x7054)
    events=list(READBACK); seeds={}
    for i,(pc,a) in enumerate(INPUTS):
        if i==3 and inputs[2]:pc=0xd59c
        if i>=len(inputs):return tuple(events),seeds,(pc,a)
        v=inputs[i];seeds[a]=v
        events.append((pc,'read',a,v))
        if i!=2:
            if i==0:w=v&0x7f
            elif i==1:w=v|4
            else:w=v|4 if inputs[2] else v&0xfb
            events.append((pc+3,'write',a,w))
    return tuple(events),seeds,None

def make_bus(readback=False,inputs=()):
    events,seeds,_=contract(readback,inputs)
    b=prior_bus(0,0)
    if not readback:return b
    rd=dict(b._reads);wr=dict(b._writes)
    existing={a for _,a,_ in PRIOR_WRITES}
    new=frozenset(a for _,_,a,_ in events)
    assert new & b.rules.keys()==existing
    for pc,a,v in PRIOR_WRITES:
        assert not b.rules[a].readable and a not in b._guarded
        wr[pc,a]=v
    for pc,op,a,v in events:
        m=rd if op=='read' else wr
        assert (pc,a) not in m
        m[pc,a]=v
    regions=tuple(r for r in b.regions if r.start not in new)
    for a in sorted(new):
        r=sorted((pc,v) for (pc,k),v in rd.items() if k==a)
        w=sorted((pc,v) for (pc,k),v in wr.items() if k==a)
        regions+=(Region(a,a,f'W2 foreground entry R={r} W={w}',reset=seeds.get(a,0),readable=bool(r)),)
    b._reads=MappingProxyType(rd);b._writes=MappingProxyType(wr);b._guarded=b._guarded|new
    Bus.__init__(b,regions)
    return b

def run_case(im,bank,readback,inputs):
    b=make_bus(readback,inputs)
    expected,_,terminal=contract(readback,inputs)
    with CpuSession(CodeMap.image_view(im,bank,2),bus=b,ie_map=(),startup_latches='w2') as c:
        p=b.run(c,60000,stops=(0xc871,),capture=True)
        assert p['stop']=='breakpoint' and p['steps']==26219
        prior=tuple((pc,a,v) for pc,op,a,v,out in p['accesses'] if op=='write' and a in (0x7054,0x7055,0x7056) and out=='ok')
        assert prior==PRIOR_WRITES
        assert c.state()['sfr'][1]==0x75
        before=c.snapshot()
        def finish():
            r=b.run(c,512,stops=(0x240b,),capture=True)
            actual=tuple((pc,op,a,v) for pc,op,a,v,out in r['accesses'] if out=='ok')
            assert actual==expected and all(t[1]!='event' for t in b.trace)
            if terminal is None:
                assert r['stop']=='breakpoint' and c.pc==0x240b and b.tick==26252
                assert (r['last']['pc'],r['last']['next_pc'],r['last']['opcode'])==(0xa9af,0x240b,2)
                assert (0xc891,0xcb26,0x22) in r['calls']
                assert (0xd59b if inputs[2]==0 else 0xd5a0,0xa9af,0x22) in r['calls']
                assert c.state()['sfr'][1]==0x71
            else:
                f=r['last']
                assert r['stop']=='trap' and f['reason']=='unmodeled-xdata' and not f['write']
                assert (f['pc'],f['address'])==terminal
            return {'readback':readback,'inputs':inputs,'steps':b.tick,'stop':r['stop'],'pc':c.pc,
                    'terminal':terminal,'access_count':len(actual),'access_sha256':digest(actual),
                    'sp':c.state()['sfr'][1],'foreground_entry':terminal is None}
        row=finish();end=c.snapshot();c.restore(before)
        assert finish()==row and c.snapshot()==end
        return row

def compare(raw):
    im=parse(raw,BASELINE)
    cases=((False,()),(True,()),(True,(0,)),(True,(0,0)),(True,(0,0,0)),
           (True,(0,0,1)),(True,(0,0,0,0)),(True,(0,0,1,0)),
           (True,(255,255,0,255)),(True,(255,255,255,255)),
           (True,(0x80,0x55,0,0xaa)),(True,(0x55,0x80,0x80,0x55)))
    rows=[run_case(im,b,*p) for b in (0,1) for p in cases]
    assert rows[:len(cases)]==rows[len(cases):]
    return {'baseline_sha256':BASELINE,'abi':15,'cases':len(rows),'replays':len(rows),
            'logical_views':2,'foreground_entries':sum(r['foreground_entry'] for r in rows),
            'rows':rows[:len(cases)],'matrix_sha256':digest(rows),'hardware_validated':False,
            'scope':'continuous logical reset to original 240B entry; no foreground iteration/USB proof'}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--out',required=True,type=Path)
    a=p.parse_args(argv);r=compare(verify_baseline(a.image))
    with a.out.open('x') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print('240B:',r['cases'],'cases /',r['replays'],'replays /',r['foreground_entries'],'entries')
    return 0
if __name__=='__main__':raise SystemExit(main())
