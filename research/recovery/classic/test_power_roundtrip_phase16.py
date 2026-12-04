"""Owner-local original standby parser/application/readback; no device I/O."""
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
    steps=reads=writes=valid=invalid=pages=disabled_gate=enabled_gate=0
    with tempfile.TemporaryDirectory() as td:
        lib=Path(td)/'ref.so'
        subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(lib)],check=True)
        dll=C.CDLL(str(lib));dll.w2_step.argtypes=[C.POINTER(CPU)];dll.w2_step.restype=C.c_int
        buffers=[(C.c_uint8*len(b)).from_buffer_copy(b) for b in code]
        for bank,rb,lun,ata,timer,armed,case in itertools.product(range(2),range(4),range(2),range(2),(0,1,6000,18000,0xffffffff),range(2),('toggle','length','reserved','flags','short')):
            # Exact fixture domains; no unspecified XDATA defaults.
            writable=set(range(0x351e,0x3539))|set(range(0x4c45,0x4c87))|{0x4e0e,0x3488+lun}|set(range(0x70b0,0x70bb))|set(range(0x3b00,0x3b28))
            readable=writable|set(range(0x341e,0x3422))|{0x0002,0x3457,0x3500,0x35df,0x35e0,0x70c0}|set(range(0x3a00,0x3a30))|{0x4c9a+lun*0x78}|set(range(0x4cfe+lun*0x78,0x4d04+lun*0x78))|set(range(0x4e03,0x4e1b))
            mem={a:0 for a in readable};mem.update({0x0002:0x10,0x3457:2,0x3500:8,0x3421:48,0x35df:0x55,0x4c6d:1,0x4e06:1,0x4c9a+lun*0x78:1,0x3488+lun:0})
            for a in (0x4c6e,0x4e0a):mem.update(zip(range(a,a+4),timer.to_bytes(4,'big')))
            saved={a:mem[a] for a in range(0x4e03,0x4e1b) if a!=0x4e0e}
            current={a:mem[a] for a in range(0x4c5f,0x4c79)}
            c=CPU();c.code=buffers[bank];c.code_size=len(code[bank]);c.put(0x81,0x6f);c.put(0xd0,rb<<3);c.put(0x40,lun);c.put(0x43,ata);c.put(0x44,2);c.put(0x23,4|(armed<<3))
            for a,v in zip(range(0x3c,0x40),(1,2,3,4)):c.put(a,v)
            unexpected=[]
            @R
            def rd(_,a,out):
                nonlocal reads
                if a not in readable:unexpected.append(('R',c.pc,a));return 1
                out[0]=mem[a];reads+=1;return 0
            @W
            def wr(_,a,v):
                nonlocal writes
                if a not in writable:unexpected.append(('W',c.pc,a));return 1
                mem[a]=v;writes+=1;return 0
            c.xread=rd;c.xwrite=wr
            def execute(entry,stop=0xffff):
                nonlocal steps
                c.pc=entry
                if stop==0xffff:c.push_pc(0xffff)
                for _ in range(5000):
                    if c.pc==stop:break
                    s=dll.w2_step(C.byref(c));steps+=1
                    assert s==0,(case,hex(c.pc),s,unexpected)
                else:raise AssertionError('step budget')
                assert c.get(0x81)==0x6f
            def verify_pages(enable):
                nonlocal pages
                for ctrl,flag,t in ((0,enable,timer),(0x40,1,0xffffffff),(0x80,1,18000),(0xc0,1,timer)):
                    for a in range(0x3b00,0x3b28):mem[a]=0xa5
                    mem[0x3521]=0x3b;mem[0x3522]=0
                    for reg,val in ((5,ctrl),(6,0x35),(7,0x21)):c.put(rb*8+reg,val)
                    execute(0x3dca)
                    assert (mem[0x3b00],mem[0x3b01],mem[0x3b03])==(0x9a,0x26,flag)
                    assert bytes(mem[a] for a in range(0x3b08,0x3b0c))==t.to_bytes(4,'big')
                    pages+=1
            def stage(enable):
                mem.update({a:0 for a in range(0x3a00,0x3a30)})
                mem.update({0x3a08:0x1a,0x3a09:0x25 if case=='length' else 0x26,0x3a0a:int(case=='reserved'),0x3a0b:enable|(2 if case=='flags' else 0),0x3421:47 if case=='short' else 48})
                mem.update(zip(range(0x3a10,0x3a14),timer.to_bytes(4,'big')))
                execute(0x08ed)
            if case!='toggle':
                stage(0);assert c.get(0xd0)&0x80,(case,bank,rb,lun)
                assert all(mem[a]==v for a,v in current.items()) and all(mem[a]==v for a,v in saved.items())
                assert mem[0x3488+lun]!=0
                invalid+=1;continue
            for enable in (0,1):
                before_counter=bytes(c.iram[0x3c:0x40]);before_armed=c.get(0x23)&8
                stage(enable);assert not c.get(0xd0)&0x80
                execute(0x3914);assert mem[0x4c6d]==enable and mem[0x4e0e]==8
                assert all(mem[a]==v for a,v in current.items() if a!=0x4c6d)
                assert all(mem[a]==v for a,v in saved.items())
                execute(0x33a2)
                assert bool(c.get(0x23)&4)==bool(enable if not wrong else 1-enable)
                assert (c.get(0x23)&8)==(8 if enable else before_armed)
                assert bytes(c.iram[0x3c:0x40])==(bytes(4) if enable else before_counter)
                r0,w0=reads,writes
                execute(0x6a99,0x6aaf if enable else 0x6b37)
                assert reads-r0==enable and writes==w0
                if enable:enabled_gate+=1
                else:disabled_gate+=1
                verify_pages(enable)
            valid+=1
    return {'baseline_sha256':BASE,'valid_roundtrips':valid,'rejected_inputs':invalid,'page_readbacks':pages,'disabled_idle_gate':disabled_gate,'restored_idle_gate':enabled_gate,'lift_steps':steps,'reads':reads,'writes':writes,'hardware_validated':False,'original_image_modified':False,'release_approved':False,'scope':'explicit original entry calls, seeded synthetic parameter/current/saved data; no real host transport or persistence'}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('backup',type=Path);p.add_argument('root',type=Path);p.add_argument('--wrong-runtime-oracle',action='store_true');a=p.parse_args();print(json.dumps(run(a.backup,a.root,a.wrong_runtime_oracle),indent=2,sort_keys=True))
