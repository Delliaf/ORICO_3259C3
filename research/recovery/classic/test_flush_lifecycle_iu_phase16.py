#!/usr/bin/env python3
"""Owner-local original W2 FLUSH lifecycle; explicit peripheral events only."""
import argparse, ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile, zipfile
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
ZIP='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
LIFT='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
def run(backup,root,stage_iu=False):
    assert hashlib.sha256(backup.read_bytes()).hexdigest()==ZIP
    with zipfile.ZipFile(backup) as z:raw=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))]
    assert len(raw)==2 and raw[0]==raw[1] and hashlib.sha256(raw[0]).hexdigest()==BASE
    code=[raw[0][i:i+0xdf65] for i in (0x10000,0x30000)];assert code[0]==code[1]
    lift=root/'phase15/out/w2_lift_LOCAL.c';assert hashlib.sha256(lift.read_bytes()).hexdigest()==LIFT
    sys.path.insert(0,str(root/'phase14'));from test_lift import CPU,R,W
    steps=reads=writes=tx=waits=turns=0;counts={}
    def inc(k):counts[k]=counts.get(k,0)+1
    with tempfile.TemporaryDirectory() as td:
        lib=pathlib.Path(td)/'ref.so';subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(lib)],check=True)
        ref=C.CDLL(str(lib));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
        for bank,rb,ctx,op,scenario,prior in itertools.product(range(2),range(4),range(2),(0x35,0x91),('ok','error','timeout','wait','wrong_owner'),(0,1)):
            c=CPU();buf=(C.c_uint8*len(code[bank])).from_buffer_copy(code[bank]);c.code=buf;c.code_size=len(buf)
            # Explicit already-dispatched foreground state and quiescent other lanes.
            for k,v in {0x81:0x6f,0xd0:rb*8,0x40:ctx,0x43:ctx,0x41:3,0x42:prior,0x45:0,0x54:0xdf,0x55:0x45,0x58:0xdf,0x59:0x58,0x5c:0xd2,0x5d:0x28,0x68:0x6a,0x69:0x76,0x6c:0xdf,0x6d:0x5c,0x98:0x50,0xa8:0x81,0xe8:0x39,0x21:0x80,0x22:0x02}.items():c.put(k,v)
            mem={a:0 for a in range(0x3424,0x343e)}
            mem.update({a:0 for a in range(0x6300,0x6314)})
            mem.update({a:0 for a in (0x3400,0x3401,0x3402,0x3403,0x3404,0x3405,0x3414,0x3415,0x3416,0x3417,0x3484,0x3509,0x350b,0x3456,0x3508,0x7018,0x7098,0x7e2d)})
            mem.update({0x35df:op,0x35e0:0,0x35e8:0,0x35ee:0,0x3513:ctx^1,0x3488+ctx:0x23 if prior else 0,0x3488+(ctx^1):0x55,0x6922:0x20,0x7e25:1,0x0002:0x10})
            mem.update({a:0xa5 for a in range(0x4b10,0x4b20)})
            mem.update({0x35d1:0x12,0x35d2:0x34,0x35fc:0xa5})
            if stage_iu:
                mem.update({a:0 for a in range(0x1480,0x1490)})
                mem.update({0x006b:0x80,0x007b:1,0x7026:0,0x6387:0,0x714c:0,0x5051:0,0x4b0d:0,0x4b0e:0,0x0082:0,0x0068:0})
            trace=[];failure=[]
            @R
            def rd(_,a,out):
                nonlocal reads
                if a not in mem:failure.append(('read',a));return 1
                out[0]=mem[a];reads+=1;trace.append(('R',a,mem[a]));return 0
            @W
            def wr(_,a,v):
                nonlocal writes
                if a not in mem:failure.append(('write',a));return 1
                mem[a]=v;writes+=1;trace.append(('W',a,v));return 0
            c.xread=rd;c.xwrite=wr
            def cb():return c.get(0x6c)*256+c.get(0x6d)
            def fg():return c.get(0x54)*256+c.get(0x55)
            def step():
                nonlocal steps,tx
                pc=c.pc;rc=ref.w2_step(C.byref(c));assert rc==0,(hex(pc),rc,scenario,hex(c.dp),failure);steps+=1
                if pc==0xdce1:tx+=1;assert not c.get(0x98)&2
            def exec_to(start,end,call):
                nonlocal waits,turns
                assert c.get(0x81)==0x6f;c.pc=start
                if call:c.push_pc(0xffff)
                for i in range(10000):
                    if i and c.pc==end:break
                    if c.pc==0xdcd9:
                        assert not c.get(0x98)&2
                        for _ in range(4):step()
                        assert c.pc==0xdcd9;waits+=4;c.put(0x98,0x52)
                    step()
                else:raise AssertionError(('budget',hex(c.pc)))
                if end!=0xa5cd:assert c.get(0x81)==0x6f
                turns+=1
            def call(a):exec_to(a,0xffff,True)
            def loop():exec_to(0x7c6f,0x7c6f,False)
            call(0xc8b6 if op==0x35 else 0xc8da)
            assert c.get(0x46)==11 and cb()==0xd349 and c.get(0x22)&1 and mem[0x3513]==ctx
            call(0x5db6);assert fg()==0xdda4
            loop();assert cb()==0xdd9a and mem[0x342e]==0xea and mem[0x7e2d]==45 and fg()==0xdda4
            loop();assert cb()==0xb8d0 and mem[0x6302]==0xea and mem[0x6312]==ctx and mem[0x6313]==0x27
            assert c.get(0xe8)==0x39 and c.get(0xa8)==0x81 # byte-latch model, not hardware guard proof
            # Distinct observed status bytes; the actual code uses 630E, not 630F.
            if scenario in ('ok','error','wrong_owner'):
                mem[0x7098]=1;mem[0x630e]=0x41 if scenario=='error' else 0x40;mem[0x630f]=0x40 if scenario=='error' else 0x41
                if scenario=='wrong_owner':mem[0x6312]=ctx^1
            else:mem[0x7098]=0;mem[0x7e2d]=0 if scenario=='timeout' else 1
            trace.clear();loop()
            if scenario=='wait':
                assert cb()==0xb8d0 and fg()==0xdda4 and c.get(0x22)&1 and c.get(0x42)==prior
                inc('pending_wait');continue
            if scenario in ('ok','wrong_owner'):
                assert cb()==0xd883 and mem[0x343c]==(ctx^1 if scenario=='wrong_owner' else ctx)
                assert not any(mem[a] for a in range(0x6300,0x6313));assert mem[0x3414]==0
            else:
                assert cb()==0xcbad and c.get(0x42)==prior and mem[0x3414]==0
                mask=0x40 if scenario=='error' else 0x20
                assert ('W',0x3414,mask) in trace and ('W',0x3414,0) in trace
                assert trace.index(('W',0x3414,mask))<trace.index(('W',0x3414,0))
            loop();assert not c.get(0x22)&1 and fg()==0xdda4
            loop();assert fg()==0xdf45
            loop();assert fg()==0xdf5e and c.get(0x42)==prior and c.get(0x46)==0
            assert mem[0x3488+(ctx^1)]==0x55 and mem[0x3488+ctx]==(0x23 if prior else 0)
            if stage_iu and not prior:
                # No manually invoked response builder before this scheduler turn.
                assert c.get(0x5c)==0xa5 and c.get(0x5d)==0x8d
                assert mem[0x4b16]==0xa5
                exec_to(0x7c6f,0xa5cd,False)
                assert mem[0x0068]==16 and mem[0x006b]==0
                assert [mem[a] for a in range(0x1480,0x1490)]==[mem[a] for a in range(0x4b10,0x4b20)]
                assert mem[0x1480]==3 and mem[0x1486]==0
                inc('actual_iu_stage_'+scenario)
            else:
                # Explicitly selected local response-construction prefixes.
                exec_to(0x9dd4,0x9de6,False);assert mem[0x35fc]==prior
                exec_to(0xa001,0xa03b if prior else 0xa05b,False)
                assert mem[0x4b10]==3 and mem[0x4b16]==(2 if prior else 0)
            inc(scenario+('_prior_error_preserved' if prior else '_no_local_error'))
    return {'baseline_sha256':BASE,'cases':counts,'total_cases':sum(v for k,v in counts.items() if not k.startswith('actual_iu_stage_')),'lift_steps':steps,'scheduler_or_entry_turns':turns,'ordered_reads':reads,'ordered_writes':writes,'uart_tx':tx,'explicit_uart_wait_steps':waits,'scope':'original C lift, seeded foreground, actual scheduler loop, explicit descriptor events and SFR byte latches; no hardware completion or host status delivery','hardware_validated':False,'release_approved':False}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('backup',type=pathlib.Path);p.add_argument('root',type=pathlib.Path);p.add_argument('--stage-iu',action='store_true');a=p.parse_args();print(json.dumps(run(a.backup,a.root,a.stage_iu),indent=2,sort_keys=True))
