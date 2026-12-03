#!/usr/bin/env python3
"""Original 673B secondary two-copy -> 67B5 port-specific command staging.
Read/write ordered compare against bounded independently authored semantic C.
"""
import ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
class Prefix(C.Structure):_fields_=[('next',C.c_uint16),('secondary',C.c_uint8)]
counts={};steps=reads=writes=0
with tempfile.TemporaryDirectory() as td:
    td=pathlib.Path(td);opts=['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared']
    subprocess.run(opts+['-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(td/'ref.so')],check=True)
    adapter=td/'adapter.c';adapter.write_text('#include <stdint.h>\ntypedef uint8_t(*R)(uint16_t);typedef void(*W)(uint16_t,uint8_t);static R r;static W w;void init(R a,W b){r=a;w=b;}uint8_t jm_xread(uint16_t a){return r(a);}void jm_xwrite(uint16_t a,uint8_t b){w(a,b);}\n')
    subprocess.run(opts+[str(pathlib.Path(__file__).with_name(x)) for x in ('jm_w2_long_submit24.c','jm_w2_nested_descriptor24.c')]+[str(adapter),'-o',str(td/'model.so')],check=True)
    ref=C.CDLL(str(td/'ref.so'));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    model=C.CDLL(str(td/'model.so'));RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8)
    model.init.argtypes=[RX,WX];model.init.restype=None
    model.jm_long_descriptor_prefix.argtypes=[C.POINTER(Prefix)];model.jm_long_descriptor_prefix.restype=None
    model.jm_long_submit.argtypes=[C.c_uint8];model.jm_long_submit.restype=None
    for bank,psw,ie,port,seed in itertools.product(range(2),(0,8,16,24),(0,0x81),(0,1),(0,1,0x5a,0x80,0xa5,0xff)):
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65]
        cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.pc=0x673b;v.code=cb;v.code_size=len(code)
        for k,z in ((0x81,0x6f),(0xd0,psw),(0xa8,ie),(0xe8,0x12),(0x86,0),(0x20,0x04|port)):v.put(k,z)
        m={0x4c07+i:(seed+53*i)&255 for i in range(4)}
        m.update({0x6318+i:0xa5 for i in range(4)});m.update({0x638c+i:0x5a for i in range(4)})
        mm=dict(m);tr=[];tm=[];missing=[]
        @R
        def rd(_,a,p):
            if a not in m:missing.append(('original',hex(v.pc),hex(a)));return 1
            p[0]=m[a];tr.append(('r',a,p[0]));return 0
        @W
        def wr(_,a,z):m[a]=z;tr.append(('w',a,z));return 0
        @RX
        def mr(a):
            if a not in mm:missing.append(('model',hex(a)));return 0
            z=mm[a];tm.append(('r',a,z));return z
        @WX
        def mw(a,z):mm[a]=z;tm.append(('w',a,z))
        v.xread=rd;v.xwrite=wr;model.init(mr,mw)
        orig_sp=v.get(0x81)
        for stop in (0x67b5,0x67d8):
            tr.clear();tm.clear()
            for i in range(5000):
                if v.pc==stop:break
                a=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(hex(a),rc,missing,tr[-5:]);steps+=1
            else:raise AssertionError(('limit',hex(v.pc),hex(stop)))
            if stop==0x67b5:
                state=Prefix(0,1);model.jm_long_descriptor_prefix(C.byref(state));assert state.next==stop
                assert len(tr)==16
            else:
                model.jm_long_submit(port)
                assert len(tr)==6 and all(z[0]=='w' for z in tr)
            assert not missing and tr==tm and m==mm,(bank,psw,ie,port,seed,hex(stop),tr,tm,missing)
            reads+=sum(z[0]=='r' for z in tr);writes+=sum(z[0]=='w' for z in tr)
        assert v.get(0x81)==orig_sp and v.get(0xa8)==ie and v.get(0x86)==0
        assert bytes(m[0x6318+i] for i in range(4))==bytes(m[0x638c+i] for i in range(4))
        assert tuple(m[0x637c+i] for i in range(4))==(0,0x58 if port else 0x11,0,0)
        assert m[0x6387]==(3 if port else 1)
        assert m.get(0x5051 if port else 0x007a)==(0x75 if port else 0x80)
        counts['port1' if port else 'port0']=counts.get('port1' if port else 'port0',0)+1
print(json.dumps({'cases':counts,'connected_cases':sum(counts.values()),'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'scope':'Same-CPU W2 673B secondary descriptor copies and 67B5 D930/D93F staging up to 67D8, before D4B3 call; not actual hardware DMA'},sort_keys=True,indent=2))
