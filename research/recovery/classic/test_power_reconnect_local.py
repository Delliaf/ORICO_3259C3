"""Offline original standby reconnect lifecycle; no device operations."""
import ctypes as C
import hashlib
import itertools
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

ROOT=Path(sys.argv[2])
BACKUP=Path(sys.argv[1])
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
assert hashlib.sha256(BACKUP.read_bytes()).hexdigest()=='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
with zipfile.ZipFile(BACKUP) as z:
    raw=[z.read(next(n for n in z.namelist() if n.endswith('spi_'+str(i)+'.bin'))) for i in (1,2)]
assert all(len(b)==524288 and hashlib.sha256(b).hexdigest()==BASE for b in raw)
views=[raw[0][p:p+0xfff0] for p in (0x10000,0x30000)]
assert views[0]==views[1]
lift=ROOT/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
sys.path.insert(0,str(ROOT/'phase14'))
from test_lift import CPU,R,W
counts=dict(sessions=0,reconnect=0,alternate=0,rearmed=0,disabled_preserved=0,reported_disabled_rearmed=0,steps=0,reads=0,writes=0,serial=0)
wrong='--wrong-oracle' in sys.argv[3:]
with tempfile.TemporaryDirectory() as td:
    lib=Path(td)/'ref.so'
    subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(ROOT/'phase14'),'-I'+str(ROOT/'phase15'),str(lift),'-o',str(lib)],check=True)
    dll=C.CDLL(str(lib));dll.w2_step.argtypes=[C.POINTER(CPU)];dll.w2_step.restype=C.c_int
    buffers=[(C.c_uint8*len(b)).from_buffer_copy(b) for b in views]
    for bank,rb,reported,runtime,armed,latch,alternate,mode,signal in itertools.product(range(2),range(4),*(range(2) for _ in range(7))):
        # Explicit finite bus fixture, not a physical event or reset.
        mem={0x3422:0x12,0x3423:0x34,0x0000:signal*2,0x7071:0x55,0x7203:0x55,0x7e24:latch,0x4c6d:reported}
        allowed_writes={0x7071,0x7203,0x7e24}
        c=CPU();c.code=buffers[bank];c.code_size=len(views[bank]);c.put(0x81,0x6f);c.put(0xd0,rb<<3)
        c.put(0x20,mode);c.put(0x22,alternate*32);c.put(0x23,runtime*4+armed*8)
        for a,v in zip(range(0x3c,0x40),(1,2,3,4)):c.put(a,v)
        before=bytes(c.iram[0x3c:0x40]);trace=[]
        @R
        def rd(_,a,out):
            if a not in mem: return 1
            out[0]=mem[a];counts['reads']+=1;trace.append(('R',a));return 0
        @W
        def wr(_,a,v):
            if a not in allowed_writes:return 1
            mem[a]=v;counts['writes']+=1;trace.append(('W',a));return 0
        c.xread=rd;c.xwrite=wr
        def call(entry):
            c.pc=entry;c.push_pc(0xffff)
            for _ in range(1000):
                if c.pc==0xffff:break
                if c.pc==0xdcd9:c.put(0x98,c.get(0x98)|2)
                if c.pc==0xdce1:counts['serial']+=1
                s=dll.w2_step(C.byref(c));counts['steps']+=1
                assert s==0,(hex(c.pc),s,trace)
            else:raise AssertionError('step budget')
            assert c.get(0x81)==0x6f
        call(0xd2db)
        if alternate:
            assert (c.get(0x68),c.get(0x69))==(0x12,0x34)
            assert bytes(c.iram[0x3c:0x40])==before and mem[0x7e24]==latch
            counts['alternate']+=1
        else:
            assert (c.get(0x68),c.get(0x69))==(0xbb,0x21)
            call((c.get(0x68)<<8)|c.get(0x69))
            assert (c.get(0x68),c.get(0x69))==(0x6a,0x76)
            effective=reported if wrong else runtime
            assert bytes(c.iram[0x3c:0x40])==(bytes(4) if effective else before)
            assert bool(c.get(0x23)&8)==bool(effective or armed)
            assert mem[0x7e24]==(1 if effective else latch)
            counts['reconnect']+=1
            counts['rearmed']+=int(runtime)
            counts['disabled_preserved']+=int(not runtime)
            counts['reported_disabled_rearmed']+=int(runtime and not reported)
        assert mem[0x4c6d]==reported and bool(c.get(0x23)&4)==bool(runtime)
        counts['sessions']+=1
print(json.dumps({**counts,'baseline_sha256':BASE,'hardware_validated':False,'original_image_modified':False,'scope':'explicit original continuation calls, synthetic flag and serial readiness, not full boot or physical USB event'},sort_keys=True,indent=2))
