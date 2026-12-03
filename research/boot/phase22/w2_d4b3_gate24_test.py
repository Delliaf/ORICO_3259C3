#!/usr/bin/env python3
"""Original 673B/67B5/67D8 -> D4B3 bounded first/latched paths.
Original Flash is used only locally, never uploaded.
"""
import ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
class Gate(C.Structure):_fields_=[('control21',C.c_uint8),('ie',C.c_uint8),('e8',C.c_uint8),('saved_e8',C.c_uint8)]
counts={};steps=reads=writes=0
with tempfile.TemporaryDirectory() as td:
    td=pathlib.Path(td);opts=['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared']
    subprocess.run(opts+['-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(td/'ref.so')],check=True)
    adapter=td/'adapter.c';adapter.write_text('#include <stdint.h>\ntypedef uint8_t(*R)(uint16_t);typedef void(*W)(uint16_t,uint8_t);static R r;static W w;void init(R a,W b){r=a;w=b;}uint8_t jm_xread(uint16_t a){return r(a);}void jm_xwrite(uint16_t a,uint8_t b){w(a,b);}\n')
    subprocess.run(opts+[str(pathlib.Path(__file__).with_name(x)) for x in ('jm_w2_d4b3_gate24.c','jm_w2_long_submit24.c','jm_w2_nested_descriptor24.c')]+[str(adapter),'-o',str(td/'model.so')],check=True)
    ref=C.CDLL(str(td/'ref.so'));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    model=C.CDLL(str(td/'model.so'));RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8)
    model.init.argtypes=[RX,WX];model.init.restype=None
    model.jm_d4b3_gate_prefix.argtypes=[C.POINTER(Gate)];model.jm_d4b3_gate_prefix.restype=C.c_uint8
    for bank,psw,ie,port,already,seed in itertools.product(range(2),(0,8,16,24),(0,1,0x80,0x81),(0,1),(0,1),(0,0x5a)):
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65]
        cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.pc=0x673b;v.code=cb;v.code_size=len(code)
        for k,z in ((0x81,0x6f),(0xd0,psw),(0xa8,ie),(0xe8,0x12),(0x86,0),(0x20,0x04|port),(0x21,already<<3),(0x6f,0x5a)):
            v.put(k,z)
        m={0x4c07+i:(seed+53*i)&255 for i in range(4)};mm=dict(m)
        tr=[];tm=[];missing=[]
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
        def run(stop):
            global steps
            for _ in range(8000):
                if v.pc==stop:return
                pc=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(hex(pc),rc,missing,tr[-5:]);steps+=1
            raise AssertionError(('limit',hex(v.pc),hex(stop)))
        run(0x67b5)
        run(0x67d8)
        assert v.get(0x81)==orig_sp and v.get(0x86)==0
        v.put(0x21,already<<3) # Explicit D4B3 latch observation, not natural producer evidence.
        mm=dict(m) # Model only D4B3, previous 673B/67B5 independently qualified in 24N/O.
        tr.clear();tm.clear()
        gate=Gate(v.get(0x21),ie,0x12,v.get(0x6f))
        run(0x67db if already else 0xdc55)
        assert model.jm_d4b3_gate_prefix(C.byref(gate))==already
        assert not missing and tr==tm and m==mm,(bank,psw,ie,port,already,seed,tr,tm,missing)
        assert v.get(0x21)==gate.control21 and v.get(0x6f)==gate.saved_e8
        assert v.get(0xa8)==ie and v.get(0xe8)==0x12
        assert v.get(0x81)==orig_sp+(0 if already else 4)
        assert not tr # D4C7..D4DA repeated writes are NOT called by this D4B3 invocation.
        if not already:
            assert gate.control21==(0x08|(0x04 if ie&1 else 0)|(0x02 if ie&0x80 else 0))
        counts['already_latched' if already else 'first_entry_boundary']=counts.get('already_latched' if already else 'first_entry_boundary',0)+1
        reads+=sum(z[0]=='r' for z in tr);writes+=sum(z[0]=='w' for z in tr)
print(json.dumps({'cases':counts,'connected_cases':sum(counts.values()),'new_prefix_reads':reads,'new_prefix_writes':writes,'original_translation_steps_including_673B':steps,'scope':'Same-CPU original 673B->67B5->67D8 D4B3 first-entry interrupt flag save to DC55 entry, or prelatched direct return67DB; neither path writes XDATA; explicit latch seed at boundary'},sort_keys=True,indent=2))
