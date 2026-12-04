#!/usr/bin/env python3
"""Original W2 wake admission and explicit post-response fixture; no device access."""
import argparse, ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile, zipfile
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
ZIP='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
LIFT='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
def run(backup,root):
    assert hashlib.sha256(backup.read_bytes()).hexdigest()==ZIP
    with zipfile.ZipFile(backup) as z:raw=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))]
    assert len(raw)==2 and raw[0]==raw[1] and hashlib.sha256(raw[0]).hexdigest()==BASE
    code=[raw[0][i:i+0xdf65] for i in (0x10000,0x30000)];assert code[0]==code[1]
    lift=root/'phase15/out/w2_lift_LOCAL.c';assert hashlib.sha256(lift.read_bytes()).hexdigest()==LIFT
    sys.path.insert(0,str(root/'phase14'));from test_lift import CPU,R,W
    steps=reads=writes=tx=waits=0;counts={}
    def inc(k):counts[k]=counts.get(k,0)+1
    with tempfile.TemporaryDirectory() as td:
        lib=pathlib.Path(td)/'ref.so';subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(lib)],check=True)
        ref=C.CDLL(str(lib));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
        for bank,rb,ctx,route,flag,response in itertools.product(range(2),range(4),range(2),range(3),(0,1),(0,1)):
            if not flag and response:continue
            c=CPU();buf=(C.c_uint8*len(code[bank])).from_buffer_copy(code[bank]);c.code=buf;c.code_size=len(buf)
            for k,v in {0x81:0x6f,0xd0:rb*8,0x40:ctx,0x43:ctx,0x48:0x40,0x49:0,0x54:0x7b,0x55:0x0d,0x6c:0xdf,0x6d:0x5c,0x98:0x50,0x21:0x80 if route==0 else 0,0x23:1}.items():c.put(k,v)
            mem={a:0 for a in range(0x3424,0x343e)}
            mem.update({0x35df:0x28,0x35e0:0,0x3f9e+ctx:flag,0x3f9e+(ctx^1):0x55,0x3513:ctx^1,0x350d:0,0x350e:0,0x350f:0,0x7cdd:0,0x7e21:0,0x7e2d:0})
            @R
            def rd(_,a,out):
                nonlocal reads
                if a not in mem:return 1
                out[0]=mem[a];reads+=1;return 0
            @W
            def wr(_,a,v):
                nonlocal writes
                if a not in mem:return 1
                mem[a]=v;writes+=1;return 0
            c.xread=rd;c.xwrite=wr
            def cb():return c.get(0x6c)*256+c.get(0x6d)
            def stk():return [mem[0x3424+2*i]*256+mem[0x3425+2*i] for i in range(3)]
            def step():
                nonlocal steps,tx
                pc=c.pc;rc=ref.w2_step(C.byref(c));assert rc==0,(hex(pc),rc,ctx,route,flag,response,hex(c.dp));steps+=1
                if pc==0xdce1:tx+=1;assert not c.get(0x98)&2
            def turn(entry,stop=0xffff):
                nonlocal waits
                assert c.get(0x81)==0x6f;c.pc=entry;c.push_pc(0xffff)
                for _ in range(5000):
                    if c.pc==stop:break
                    if c.pc==0xdcd9:
                        assert not c.get(0x98)&2
                        for i in range(4):step()
                        assert c.pc==0xdcd9;waits+=4;c.put(0x98,0x52)
                    step()
                else:raise AssertionError(('budget',hex(c.pc)))
                if stop==0xffff:assert c.get(0x81)==0x6f
            entry=0x9e11 if route==2 else 0x7b0d
            if not flag:
                turn(entry,0xbe9f if route==0 else 0xac1e);assert not c.get(0x22)&1 and c.get(0x45)==0 and not any(stk());inc('direct_rw_boundary');continue
            turn(entry);assert c.get(0x22)&1 and cb()==0xcce8 and c.get(0x54)==0x9e and c.get(0x55)==0x11
            assert mem[0x350d+ctx]==2 and mem[0x7e21]==(0x50 if route==1 else 0x64)
            turn(cb());assert cb()==0xd38b and c.get(0x45)==2 and stk()==[0xc329,0xb748,0] and mem[0x3513]==ctx
            turn(cb());assert cb()==0xdd9a and mem[0x342e]==0xe5 and mem[0x7e2d]==5
            # Independent post-response fixture, not execution of DD9A or DMA.
            mem[0x342c]=response;c.put(0x6c,0xd8);c.put(0x6d,0x83)
            turn(cb());assert cb()==0xc329 and stk()==[0xb748,0,0] and c.get(0x45)==1
            turn(cb());assert cb()==0xd883 and mem[0x3f9e+ctx]==int(not response)
            turn(cb());assert cb()==0xb748 and c.get(0x45)==0 and not any(stk())
            turn(cb());assert mem[0x3f9e+(ctx^1)]==0x55
            if response:
                assert cb()==0xd883 and c.get(0x34)==3 and c.get(0x22)&1
                turn(cb());assert cb()==0xdf5c and not c.get(0x22)&1;inc('wake_response_nonzero_releases_busy')
            else:
                assert cb()==0xd0a7 and c.get(0x45)==3 and stk()==[0xd38b,0xc329,0xb748]
                turn(cb());assert cb()==0xdd9a and mem[0x342e]==0xe1 and mem[0x7e2d]==30 and c.get(0x22)&1;inc('wake_response_zero_schedules_e1')
    return {'baseline_sha256':BASE,'cases':counts,'total_cases':sum(counts.values()),'lift_steps':steps,'ordered_reads':reads,'ordered_writes':writes,'uart_tx':tx,'explicit_uart_wait_steps':waits,'scope':'original C lift, actual local admission and callback entries, explicit post-response fixture; no physical completion or autonomous scheduler','hardware_validated':False,'release_approved':False}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('backup',type=pathlib.Path);p.add_argument('root',type=pathlib.Path);a=p.parse_args();print(json.dumps(run(a.backup,a.root),indent=2,sort_keys=True))
