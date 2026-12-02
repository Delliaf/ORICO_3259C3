"""Original reset through C09B and DE01, explicit candidate byte latches only."""
import argparse
import json
from pathlib import Path
from types import MappingProxyType
from emulator.hardware.bus import Bus,Region
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,native_bus,digest

PRE = (
 (0xd9e9,0x7026,0x80),(0xd9eb,0x7026,0),
 (0xd7e4,0x5050,0xe0),(0xd7e8,0x5054,0xe0),(0xd7ee,0x5051,0x80),
 (0xd8f8,0x008a,1),(0xd8fa,0x008a,0),(0xd8ff,0x007a,1),(0xd901,0x007a,0),
 (0xdeb9,0x7008,0xff),(0xddf4,0x6920,1),(0xddf6,0x6920,0),
 (0xdece,0x6387,0x80),(0xd4cc,0x632c,0x0c),(0xd4d1,0x632f,0),
 (0xd4d5,0x632c,0),(0xd4d9,0x632f,0),(0xdf19,0x6387,0),
)
AFTER_7019 = (
 (0xaf45,0x6370,0x94),(0xaf49,0x6371,0x70),(0xaf4c,0x6372,0),(0xaf4e,0x6373,0),
 (0xaf54,0x6378,0x94),(0xaf58,0x6379,0x70),(0xaf5b,0x637a,0),(0xaf5d,0x637b,0),
 (0xd934,0x637c,0),(0xd938,0x637d,0x11),(0xd93b,0x637e,0),(0xd93d,0x637f,0),
 (0xaf66,0x6380,0xff),(0xaf6a,0x6381,3),(0xaf6d,0x6382,0),(0xaf6f,0x6383,0),
 (0xaf75,0x632b,0x80),
)
RAM = (
 (0xb394,0x3466,1),(0xb396,0x3467,1),(0xb39a,0x3468,9),(0xb39e,0x3469,6),
 (0xb3a0,0x346a,6),(0xb3a3,0x346b,7),(0xb3a8,0x3487,0),(0xb3b0,0x3497,0xff),(0xb3b5,0x346f,0),
)
AFTER_7C20 = ((0xcb0d,0x7c02,0x42),(0xcb13,0x7c0d,0x4d),(0xcb19,0x7c0f,0x4f),
              (0xcb1c,0x7c10,0x50),(0xcb22,0x7c12,0x52))

def write_events(rows):
    return tuple((pc,'write',a,v) for pc,a,v in rows)

def contract(x7019=None,x7c20=None):
    if any(v is not None and (type(v) is not int or not 0<=v<=255) for v in (x7019,x7c20)):
        raise ValueError('explicit byte or None')
    if x7c20 is not None and x7019 is None:
        raise ValueError('preceding observation required')
    events=write_events(PRE); seeds={}
    if x7019 is None:return events,seeds,(0xaf3c,0x7019)
    seeds[0x7019]=x7019
    events+=((0xaf3c,'read',0x7019,x7019),(0xaf3f,'write',0x7019,x7019&0x7f))
    events+=write_events(AFTER_7019)+write_events(RAM)
    if x7c20 is None:return events,seeds,(0xde04,0x7c20)
    seeds[0x7c20]=x7c20
    events+=((0xde04,'read',0x7c20,x7c20),)
    if x7c20:return events,seeds,None
    return events+write_events(AFTER_7C20),seeds,(0xc871,0x7054)

def make_bus(x7019=None,x7c20=None):
    events,seeds,_=contract(x7019,x7c20)
    b=native_bus((0,)*8,0)
    # RAM already covered by qualified zero loop. Existing 5051 gains only the
    # one new write site; all other existing permissions remain unchanged.
    mmio=[e for e in events if not 0x3000<=e[2]<=0x4fef]
    rd=dict(b._reads); wr=dict(b._writes)
    new=frozenset(a for _,_,a,_ in mmio)
    assert new & b.rules.keys()=={0x5051}
    for pc,op,a,v in mmio:
        m=rd if op=='read' else wr
        assert (pc,a) not in m
        m[pc,a]=v
    regions=tuple(r for r in b.regions if r.start not in new)
    for a in sorted(new):
        r=sorted((pc,v) for (pc,k),v in rd.items() if k==a)
        w=sorted((pc,v) for (pc,k),v in wr.items() if k==a)
        regions+=(Region(a,a,f'W2 C09B sites R={r} W={w}',reset=seeds.get(a,0),readable=bool(r)),)
    b._reads=MappingProxyType(rd);b._writes=MappingProxyType(wr)
    b._guarded=b._guarded|new
    Bus.__init__(b,regions)
    return b

def run_case(im,bank,x7019,x7c20):
    b=make_bus(x7019,x7c20)
    expected,_,terminal=contract(x7019,x7c20)
    with CpuSession(CodeMap.image_view(im,bank,2),bus=b,ie_map=(),startup_latches='w2') as c:
        p=b.run(c,60000,stops=(0xc0aa,))
        assert p['stop']=='breakpoint' and p['steps']==25992 and c.state()['sfr'][1]==0x73
        start=c.snapshot()
        def finish():
            r=b.run(c,512,capture=True)
            actual=tuple((pc,op,a,v) for pc,op,a,v,out in r['accesses'] if out=='ok')
            assert actual[:len(expected)]==expected
            assert (0xdc96,0xa9a3,0x22) in r['calls']
            assert all(t[1]!='event' for t in b.trace)
            if terminal is not None:
                f=r['last']
                assert actual==expected and r['stop']=='trap' and f['reason']=='unmodeled-xdata' and not f['write']
                assert (f['pc'],f['address'])==terminal
                assert b.tick==({0xaf3c:26086,0xde04:26199,0xc871:26219}[terminal[0]])
            else:
                assert r['stop']=='budget' and c.pc in (0xde01,0xde04,0xde05)
                assert actual[len(expected):] and all(e==expected[-1] for e in actual[len(expected):])
                assert b.tick==25992+512
            return {'x7019':x7019,'x7c20':x7c20,'pc':c.pc,'steps':b.tick,'stop':r['stop'],
                    'terminal':terminal,'access_count':len(actual),'access_sha256':digest(actual),
                    'c09b_returned':True,'sp':c.state()['sfr'][1]}
        row=finish();end=c.snapshot();c.restore(start)
        assert finish()==row and c.snapshot()==end
        return row

def compare(raw):
    im=parse(raw,BASELINE)
    cases=((None,None),(0,None),(0,0),(0x80,0),(0xff,0),(0x55,0),(0,1),(0xff,255))
    rows=[run_case(im,b,*p) for b in (0,1) for p in cases]
    assert rows[:len(cases)]==rows[len(cases):]
    return {'baseline_sha256':BASELINE,'abi':15,'cases':len(rows),'replays':len(rows),
            'logical_views':2,'rows':rows[:len(cases)],'matrix_sha256':digest(rows),
            'hardware_validated':False,'scope':'continuous reset through C09B; DE01 wait or C871 boundary'}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--out',required=True,type=Path)
    a=p.parse_args(argv);r=compare(verify_baseline(a.image))
    with a.out.open('x') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print('C09B:',r['cases'],'cases /',r['replays'],'replays')
    return 0
if __name__=='__main__':raise SystemExit(main())
