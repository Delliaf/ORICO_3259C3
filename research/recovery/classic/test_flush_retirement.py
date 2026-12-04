#!/usr/bin/env python3
"""Original W2 response staging and local retirement, owner-local only."""
import argparse, ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile, zipfile
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
def run(backup,root):
    with zipfile.ZipFile(backup) as z: raw=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))]
    assert len(raw)==2 and raw[0]==raw[1] and hashlib.sha256(raw[0]).hexdigest()==BASE
    code=[raw[0][i:i+0xdf65] for i in (0x10000,0x30000)];assert code[0]==code[1]
    lift=root/'phase15/out/w2_lift_LOCAL.c';assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
    sys.path.insert(0,str(root/'phase14'));from test_lift import CPU,R,W
    counts={};steps=reads=writes=0
    def inc(k):counts[k]=counts.get(k,0)+1
    with tempfile.TemporaryDirectory() as td:
        lib=pathlib.Path(td)/'ref.so';subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(lib)],check=True)
        ref=C.CDLL(str(lib));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
        for bank,rb,owner,live,err,count,gate in itertools.product(range(2),range(4),(0,1),range(8),(0,1),(0,1,2,255),(0,1)):
            c=CPU();buf=(C.c_uint8*len(code[bank])).from_buffer_copy(code[bank]);c.code=buf;c.code_size=len(buf)
            for k,v in {0x81:0x6f,0xd0:rb*8,0x40:owner,0x43:owner,0x42:err,0x5c:0xa5,0x5d:0x8d,0xa8:0x81}.items():c.put(k,v)
            tag=0x1234 if owner==0 else 0xabcd
            m={a:0 for l,h in ((0x4b10,0x4b50),(0x1480,0x14c0),(0x3a00,0x3a80),(0x4c0b,0x4c13),(0x780a,0x7810)) for a in range(l,h)}
            m.update({0x006b:0x80,0x007b:1,0x7026:0,0x6387:0,0x714c:0,0x5051:0,0x4b0d:0,0x4b0e:0,0x4b0c:0xff,0x0082:0,0x0068:0,0x35d1:tag>>8,0x35d2:tag&255,0x3488+owner:0x26 if err else 0,0x3488+(owner^1):0x55,0x341c:0,0x341d:0,0x780d:(live<<5)|0x1f,0x780c:2 if gate else 0,0x781b:0x3f if gate else 0x1b,0x7806:0xa5,0x7808:0,0x78e0:0,0x78e1:0,0x3fcf:0,0x008b:0xa5})
            m.update({0x41e3+i:(count if i==live else 0x30+i) for i in range(8)})
            initial=dict(m);trace=[];fault=[]
            @R
            def rd(_,a,out):
                nonlocal reads
                if a not in m:fault.append(('R',a));return 1
                out[0]=m[a];reads+=1;trace.append(('R',a,m[a]));return 0
            @W
            def wr(_,a,v):
                nonlocal writes
                if a not in m:fault.append(('W',a,v));return 1
                m[a]=v;writes+=1;trace.append(('W',a,v));return 0
            c.xread=rd;c.xwrite=wr
            def call(entry):
                nonlocal steps
                assert c.get(0x81)==0x6f;c.pc=entry;c.push_pc(0xffff)
                for _ in range(5000):
                    if c.pc==0xffff:break
                    pc=c.pc;rc=ref.w2_step(C.byref(c));assert rc==0,(hex(pc),rc,fault);steps+=1
                else:raise AssertionError(('budget',hex(c.pc)))
                assert c.get(0x81)==0x6f
            call(0xa58d)
            assert m[0x0068]==(34 if err else 16) and m[0x006b]==0 and m[0x1480]==3 and m[0x1486]==2*err
            assert m[0x1482]*256+m[0x1483]==tag
            assert m[0x780a]==tag&255 and m[0x780b]==tag>>8
            assert m[0x7806]==(0xa5 if gate else 0x1b) and m[0x78e0]==0x80 and m[0x78e1]==(0x80 if gate else 0)
            assert all(m[0x41e3+i]==((count-1)&255 if i==live else initial[0x41e3+i]) for i in range(8))
            assert m[0x780c]==0 and all(m[a]==255 for a in (0x780d,0x780e,0x780f)) and m[0x7808]==0x1f
            assert c.get(0x5c)*256+c.get(0x5d)==0xb974 and c.get(0x40)==c.get(0x43)==owner and c.get(0x42)==err
            assert m[0x3488+owner]==0 and m[0x3488+(owner^1)]==0x55
            inc('staged_check_condition' if err else 'staged_good')
            if live!=owner:inc('live_selector_differs')
            if count==0:inc('zero_counter_wraps')
            snap=dict(m);trace.clear();call(0xb974)
            assert c.get(0x5c)*256+c.get(0x5d)==0xb974 and m==snap and trace==[('R',0x006b,0)]
            inc('pending_ready_gate')
            m[0x006b]=0x80;trace.clear();call(0xb974)
            assert c.get(0x5c)*256+c.get(0x5d)==0x551c and m[0x3fcf]==255 and m[0x4b0d]==0 and m[0x4b0e]==255
            assert [v for op,a,v in trace if op=='W' and a==0x008b]==[0,0]
            assert c.get(0x42)==err and m[0x3488+owner]==0 and m[0x1486]==2*err
            inc('explicit_ready_advances')
    return {'baseline_sha256':BASE,'cases':counts,'total_sessions':counts['staged_good']+counts['staged_check_condition'],'lift_steps':steps,'reads':reads,'writes':writes,'scope':'original A58D through B69E and B974 in seeded mode0 state; explicit ready input; no physical delivery, reachability, or patched image','hardware_validated':False,'release_approved':False}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('backup',type=pathlib.Path);p.add_argument('root',type=pathlib.Path);a=p.parse_args();print(json.dumps(run(a.backup,a.root),indent=2,sort_keys=True))
