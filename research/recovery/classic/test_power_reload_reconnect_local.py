"""Offline original reload, reconnect and report consistency; no device I/O."""
import argparse
import ctypes as C
import hashlib
import itertools
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
ZIP='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
LIFT='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'


def run(backup, root, wrong=False):
    assert hashlib.sha256(backup.read_bytes()).hexdigest()==ZIP
    with zipfile.ZipFile(backup) as z:
        raw=[z.read(next(n for n in z.namelist() if n.endswith('spi_'+str(i)+'.bin'))) for i in (1,2)]
    assert all(len(b)==524288 and hashlib.sha256(b).hexdigest()==BASE for b in raw)
    code=[raw[0][p:p+0xfff0] for p in (0x10000,0x30000)]
    assert code[0]==code[1]
    lift=root/'phase15/out/w2_lift_LOCAL.c'
    assert hashlib.sha256(lift.read_bytes()).hexdigest()==LIFT
    sys.path.insert(0,str(root/'phase14'))
    from test_lift import CPU,R,W
    counts=dict(sessions=0,steps=0,reads=0,writes=0,reported_disabled=0,
                runtime_report_disagreement=0,armed_gate_open=0,gate_closed=0,
                reported_disabled_gate_open=0,serial=0)
    with tempfile.TemporaryDirectory() as td:
        lib=Path(td)/'ref.so'
        subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(lib)],check=True)
        dll=C.CDLL(str(lib));dll.w2_step.argtypes=[C.POINTER(CPU)];dll.w2_step.restype=C.c_int
        buffers=[(C.c_uint8*len(b)).from_buffer_copy(b) for b in code]
        for bank,rb,saved,current,armed,ie,timer,signal in itertools.product(range(2),range(4),range(2),range(2),range(2),range(2),(0,1,599,600,6000,18000,0xffffffff),range(2)):
            writable=set(range(0x4c6d,0x4c72))|{0x4c74,0x4c75,0x4c77}|set(range(0x3521,0x3527))|set(range(0x3b00,0x3b28))|{0x7071,0x7203,0x7e24}
            readable=writable|{0x4e03,0x4e04,0x4e06,0x4e17,0x4e18,0x4e19,0x4e1a,0x0002,0x0000}|set(range(0x4e0a,0x4e0e))
            mem={a:0 for a in readable};mem.update({0x4e06:saved,0x4c6d:current,0x4c77:0xa5,0x4e03:0x36,0x4e04:0x12,0x4e17:1,0x4e18:0,0x4e19:1,0x4e1a:0,0x0002:signal*16,0x0000:signal*2})
            mem.update(zip(range(0x4e0a,0x4e0e),timer.to_bytes(4,'big')))
            mem.update(zip(range(0x4c6e,0x4c72),(timer^0xffffffff).to_bytes(4,'big')))
            original_saved={a:mem[a] for a in readable-writable}
            c=CPU();c.code=buffers[bank];c.code_size=len(code[bank]);c.put(0x81,0x6f);c.put(0xd0,rb<<3);c.put(0xa8,ie*0x80);c.put(0x23,current*4+armed*8)
            for a,v in zip(range(0x3c,0x40),(1,2,3,4)):c.put(a,v)
            unexpected=[]
            @R
            def rd(_,a,out):
                if a not in readable:unexpected.append(('R',c.pc,a));return 1
                out[0]=mem[a];counts['reads']+=1;return 0
            @W
            def wr(_,a,v):
                if a not in writable:unexpected.append(('W',c.pc,a));return 1
                mem[a]=v;counts['writes']+=1;return 0
            c.xread=rd;c.xwrite=wr
            def execute(entry,stops=(0xffff,)):
                c.pc=entry
                if stops==(0xffff,):c.push_pc(0xffff)
                for _ in range(5000):
                    if c.pc in stops:break
                    if c.pc==0xdcd9:c.put(0x98,c.get(0x98)|2)
                    if c.pc==0xdce1:counts['serial']+=1
                    s=dll.w2_step(C.byref(c));counts['steps']+=1
                    assert s==0,(hex(c.pc),s,unexpected)
                else:raise AssertionError('step budget')
                assert c.get(0x81)==0x6f
                return c.pc
            execute(0x8b2e)
            assert mem[0x4c6d]==saved
            assert bytes(mem[a] for a in range(0x4c6e,0x4c72))==timer.to_bytes(4,'big')
            assert mem[0x4c74]==0x36 and mem[0x4c75]==0x12
            assert mem[0x4c77]==((0xa5&0xcc)|0x11)
            assert c.get(0xa8)==ie*0x80
            assert bool(c.get(0x23)&4)
            assert bool(c.get(0x23)&8)==bool(armed)
            assert bytes(c.iram[0x3c:0x40])==b'\x01\x02\x03\x04'
            mem[0x3521]=0x3b;mem[0x3522]=0
            for reg,val in ((5,0),(6,0x35),(7,0x21)):c.put(rb*8+reg,val)
            execute(0x3dca)
            assert mem[0x3b03]==saved
            assert bytes(mem[a] for a in range(0x3b08,0x3b0c))==timer.to_bytes(4,'big')
            counts['reported_disabled']+=int(saved==0)
            counts['runtime_report_disagreement']+=int(bool(c.get(0x23)&4)!=bool(mem[0x3b03]))
            # Invoke original reconnect continuation, then its actual selected next entry.
            execute(0xd2db)
            assert (c.get(0x68),c.get(0x69))==(0xbb,0x21)
            execute((c.get(0x68)<<8)|c.get(0x69))
            assert (c.get(0x68),c.get(0x69))==(0x6a,0x76)
            assert bool(c.get(0x23)&8)==bool(saved if wrong else True)
            assert c.get(0x23)&12==12 and bytes(c.iram[0x3c:0x40])==bytes(4)
            assert mem[0x7e24]==1 and mem[0x4c6d]==saved
            terminal=execute(0x6a99,(0x6aaf,0x6b37))
            assert (terminal==0x6aaf)==bool(signal)
            counts['armed_gate_open']+=int(terminal==0x6aaf)
            counts['reported_disabled_gate_open']+=int(saved==0 and terminal==0x6aaf)
            counts['gate_closed']+=int(terminal==0x6b37)
            assert all(mem[a]==v for a,v in original_saved.items())
            counts['sessions']+=1
    return {**counts,'baseline_sha256':BASE,'hardware_validated':False,'original_image_modified':False,'release_approved':False,'scope':'same CPU original reload, page readback, reconnect-selected continuation, idle gate prefix; explicit entry and link fixtures, no physical USB or boot'}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('backup',type=Path);p.add_argument('root',type=Path);p.add_argument('--wrong-reconnect-oracle',action='store_true');a=p.parse_args();print(json.dumps(run(a.backup,a.root,a.wrong_reconnect_oracle),indent=2,sort_keys=True))
