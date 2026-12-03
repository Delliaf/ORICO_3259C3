"""Owner-local standby current/saved RAM shadow and reload; no device I/O."""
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
    counts=dict(sessions=0,steps=0,reads=0,writes=0,temporary_shadow_unchanged=0,
                saved_shadow_updated=0,reload_report_mismatch=0,projection_correct=0)
    with tempfile.TemporaryDirectory() as td:
        lib=Path(td)/'ref.so'
        subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(lib)],check=True)
        dll=C.CDLL(str(lib));dll.w2_step.argtypes=[C.POINTER(CPU)];dll.w2_step.restype=C.c_int
        buffers=[(C.c_uint8*len(b)).from_buffer_copy(b) for b in code]
        for bank,rb,lun,ata,save,enable,timer in itertools.product(range(2),range(4),range(2),range(2),range(2),range(2),(0,600,6000,18000,0xffffffff)):
            writable=set(range(0x351e,0x3539))|set(range(0x4c45,0x4c87))|set(range(0x4e03,0x4e1b))|{0x3488+lun}|set(range(0x70b0,0x70bb))|set(range(0x3b00,0x3b28))
            readable=writable|set(range(0x341e,0x3422))|{0x3457,0x3500,0x35df,0x35e0,0x70c0}|set(range(0x3a00,0x3a30))|{0x4c9a+lun*0x78}|set(range(0x4cfe+lun*0x78,0x4d04+lun*0x78))
            old=1-enable;oldtimer=timer^0xffffffff
            mem={a:0 for a in readable};mem.update({0x3457:2,0x3500:8,0x3421:48,0x35df:0x55,0x35e0:save,0x4c6d:old,0x4e06:old,0x4c9a+lun*0x78:1,0x3488+lun:0})
            for a in (0x4c6e,0x4e0a):mem.update(zip(range(a,a+4),oldtimer.to_bytes(4,'big')))
            mem.update({0x3a08:0x1a,0x3a09:0x26,0x3a0b:enable})
            mem.update(zip(range(0x3a10,0x3a14),timer.to_bytes(4,'big')))
            c=CPU();c.code=buffers[bank];c.code_size=len(code[bank]);c.put(0x81,0x6f);c.put(0xd0,rb<<3);c.put(0x40,lun);c.put(0x43,ata);c.put(0x44,2);c.put(0x23,old*4)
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
            def execute(entry):
                c.pc=entry;c.push_pc(0xffff)
                for _ in range(5000):
                    if c.pc==0xffff:break
                    s=dll.w2_step(C.byref(c));counts['steps']+=1
                    assert s==0,(hex(c.pc),s,unexpected)
                else:raise AssertionError('step budget')
                assert c.get(0x81)==0x6f
            def fields(flag,base):
                return (mem[flag],int.from_bytes(bytes(mem[a] for a in range(base,base+4)),'big'))
            execute(0x08ed);assert not c.get(0xd0)&0x80
            execute(0x3914);assert fields(0x4c6d,0x4c6e)==(enable,timer)
            expected=(enable,timer) if save else (old,oldtimer)
            assert fields(0x4e06,0x4e0a)==((old,oldtimer) if wrong and save else expected)
            assert mem[0x4e0e]==(0x0e if save else 8)
            counts['saved_shadow_updated' if save else 'temporary_shadow_unchanged']+=1
            execute(0x33a2);assert bool(c.get(0x23)&4)==bool(enable)
            counts['projection_correct']+=1
            # Explicit logical configuration reload, not a physical reset or storage write.
            execute(0x8b2e);assert fields(0x4c6d,0x4c6e)==expected
            assert fields(0x4e06,0x4e0a)==expected
            assert c.get(0x23)&4
            mem[0x3521]=0x3b;mem[0x3522]=0
            for reg,val in ((5,0),(6,0x35),(7,0x21)):c.put(rb*8+reg,val)
            execute(0x3dca);assert fields(0x3b03,0x3b08)==expected
            counts['reload_report_mismatch']+=int(expected[0]==0)
            counts['sessions']+=1
    return {**counts,'baseline_sha256':BASE,'hardware_validated':False,'original_image_modified':False,'release_approved':False,'scope':'explicit original parser, current/saved RAM shadow update, runtime projection and reload; no nonvolatile write or physical reset'}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('backup',type=Path);p.add_argument('root',type=Path);p.add_argument('--wrong-save-oracle',action='store_true');a=p.parse_args();print(json.dumps(run(a.backup,a.root,a.wrong_save_oracle),indent=2,sort_keys=True))
