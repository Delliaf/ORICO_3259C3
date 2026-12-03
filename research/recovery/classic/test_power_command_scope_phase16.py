"""Owner-local explicit power-command scope; no device I/O."""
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
    counts=dict(sessions=0,steps=0,reads=0,writes=0,uart_bytes=0,
                basic_stop_accepted=0,explicit_condition_accepted=0,
                conditional_accepted=0,conditional_rejected=0,conditional_disabled_ready_rejected=0)
    with tempfile.TemporaryDirectory() as td:
        lib=Path(td)/'ref.so'
        subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(lib)],check=True)
        dll=C.CDLL(str(lib));dll.w2_step.argtypes=[C.POINTER(CPU)];dll.w2_step.restype=C.c_int
        buffers=[(C.c_uint8*len(b)).from_buffer_copy(b) for b in code]
        for bank,rb,lun,ata,enable,armed,state,immed,condition in itertools.product(range(2),range(4),range(2),range(2),range(2),range(2),range(4),range(2),(0,0x30,0xb0)):
            writable={0x3508,0x350d,0x350e,0x7cdd,0x3488+lun}
            readable=writable|{0x350f,0x35e0,0x35e2,0x35e3,0x35e4}
            mem={a:0 for a in readable};mem.update({0x350d:3,0x350e:3,0x350d+ata:state,0x350f:3,0x35e0:immed,0x35e3:condition,0x3488+lun:0})
            c=CPU();c.code=buffers[bank];c.code_size=len(code[bank]);c.put(0x81,0x6f);c.put(0xd0,rb<<3);c.put(0x40,lun);c.put(0x43,ata);c.put(0x23,enable*4+armed*8);c.put(0x6c,0x12);c.put(0x6d,0x34)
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
            c.pc=0x33d2;c.push_pc(0xffff)
            peer=mem[0x350d+1-ata]
            for _ in range(5000):
                if c.pc==0xffff:break
                if c.pc==0xdcd9:c.put(0x98,c.get(0x98)|2)
                if c.pc==0xdce1:counts['uart_bytes']+=1
                s=dll.w2_step(C.byref(c));counts['steps']+=1
                assert s==0,(hex(c.pc),s,unexpected)
            else:raise AssertionError('step budget')
            assert c.get(0x81)==0x6f and mem[0x350d+1-ata]==peer
            assert bool(c.get(0x23)&4)==bool(enable)
            if condition==0:
                accepted=state==2
                assert mem[0x350d+ata]==(0 if state in (1,2) else state)
                counts['basic_stop_accepted']+=int(accepted)
            elif condition==0x30:
                accepted=state==2
                assert mem[0x350d+ata]==(1 if state in (0,2) else state)
                counts['explicit_condition_accepted']+=int(accepted)
            else:
                accepted=enable and state==2
                assert mem[0x350d+ata]==(1 if accepted else state)
                assert mem[0x3488+lun]==(0 if accepted or wrong else 4)
                assert c.get(0x42)==int(not accepted)
                counts['conditional_accepted']+=int(accepted)
                counts['conditional_rejected']+=int(not accepted)
                counts['conditional_disabled_ready_rejected']+=int(not enable and state==2)
            assert bool(c.get(0x22)&1)==bool(accepted)
            assert (c.get(0x6c),c.get(0x6d))==((0xcd,6) if accepted else (0x12,0x34))
            counts['sessions']+=1
    return {**counts,'baseline_sha256':BASE,'hardware_validated':False,'original_image_modified':False,'release_approved':False,'scope':'explicit original power-command parser with seeded command/state and synthetic UART readiness; stop at software scheduling boundary'}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('backup',type=Path);p.add_argument('root',type=Path);p.add_argument('--wrong-rejection-oracle',action='store_true');a=p.parse_args();print(json.dumps(run(a.backup,a.root,a.wrong_rejection_oracle),indent=2,sort_keys=True))
