#!/usr/bin/env python3
"""Same-CPU original W2 inquiry admission through foreground response selection."""
import ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
counts={};steps=reads=writes=turns=0
with tempfile.TemporaryDirectory() as td:
    lib=pathlib.Path(td)/'ref.so'
    subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(lib)],check=True)
    ref=C.CDLL(str(lib));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    for bank,psw,direction,logical,count,request,kind in itertools.product(range(2),(0,8,16,24),(0,1),(0,1,2),(1,3),(0,1,64,65),('valid','control','flags')):
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65];cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.code=cb;v.code_size=len(code)
        for k,z in ((0x81,0x6f),(0xd0,psw),(0xa8,0x81),(0xe8,0x12),(0x20,direction),(0x44,count),(0x47,14),(0x4a,2),(0x4b,0),(0x4c,1)):v.put(k,z)
        m={0x780d:logical<<5,0x780c:16,0x41f2:0,0x7019:255,0x5056:0,0x5082:255,0x35df:0x12,0x35e0:3 if kind=='flags' else 1,0x35e1:0xb1,0x35e2:request>>8,0x35e3:request&255,0x35e4:1 if kind=='control' else 0,0x3456:0xa5,0x3508:0xa5,0x3459:0xa5,0x3457:1,0x3458:2,0x3488+logical:0xa5,0x3fa9+logical:1,**dict.fromkeys(range(0x341c,0x3422),0xa5),**dict.fromkeys(range(0x3498,0x349c),0xa5),**dict.fromkeys(range(0x3a00,0x3b00),0xa5)};tr=[]
        @R
        def rd(_,a,p):
            if a not in m:return 1
            p[0]=m[a];tr.append(('r',a,p[0]));return 0
        @W
        def wr(_,a,z):m[a]=z;tr.append(('w',a,z));return 0
        v.xread=rd;v.xwrite=wr
        def ptr(a):return v.get(a)<<8|v.get(a+1)
        def run(entry,*,initial=False):
            global steps,turns,reads,writes
            if not initial:assert ptr(0x5c)==entry
            tr.clear();v.pc=entry;v.push_pc(0xffff)
            for i in range(5000):
                if v.pc==0xffff:break
                pc=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(hex(pc),rc,tr[-5:]);steps+=1
            else:raise AssertionError('limit')
            assert v.get(0x81)==0x6f and v.get(0xa8)==0x81 and v.get(0xe8)==0x12
            turns+=1;reads+=sum(x[0]=='r' for x in tr);writes+=sum(x[0]=='w' for x in tr)
        run(0x55d1,initial=True);assert ptr(0x5c)==0x7710 and ptr(0x54)==0x7b0d and v.get(0x40)==logical and v.get(0x43)==(2,0,1)[logical]
        for expected in (0x8aae,0x48ea,0x5db6,0xdf45,0xdf5e):
            run(0x7710);assert ptr(0x54)==expected,(hex(expected),hex(ptr(0x54)))
            if expected!=0xdf5e:assert ptr(0x5c)==0x7710
            if expected==0x5db6:
                invalid=kind!='valid' or logical>=count
                assert v.get(0x42)==int(invalid)
                assert v.get(0x41)==(3 if kind!='valid' else 4)
                assert (m[0x341c]<<8|m[0x341d])==(min(64,request) if not invalid else 0)
        invalid=kind!='valid' or logical>=count
        expected=0xa58d if invalid or request==0 else (0x7ff5 if direction else 0xcc0f)
        assert ptr(0x5c)==expected,(hex(expected),hex(ptr(0x5c)))
        assert v.get(0x42)==int(invalid) and m[0x3488+logical]==(4 if invalid else 0)
        if invalid:assert m[0x341c]==m[0x341d]==0
        else:assert m[0x3a01]==0xb1 and m[0x3a03]==0x3c and m[0x3a05]==1
        key='reject_status' if invalid else 'zero_length_status' if request==0 else 'data_route_1' if direction else 'data_route_0'
        counts[key]=counts.get(key,0)+1
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'callback_turns':turns,'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'scope':'same-CPU original inquiry from bounded ingress through actual dispatch and foreground data/status selection; no endpoint transfer'},sort_keys=True,indent=2))
