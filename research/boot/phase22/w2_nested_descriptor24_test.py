#!/usr/bin/env python3
"""Original W2 0xD228 indirect callback and 0x673B descriptor prefix differential.
Strict ordered MOVX traces, register-bank and callback-stack checks; no device.
"""
import ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
class Nested(C.Structure):
    _fields_=[('foreground',C.c_uint16),('response',C.c_uint16),('saved_response',C.c_uint16),('flag22',C.c_uint8),('carry',C.c_uint8)]
class Prefix(C.Structure):
    _fields_=[('next',C.c_uint16),('secondary',C.c_uint8)]
counts={};steps=reads=writes=0
with tempfile.TemporaryDirectory() as td:
    td=pathlib.Path(td)
    opts=['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared']
    subprocess.run(opts+['-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(td/'ref.so')],check=True)
    adapter=td/'adapter.c'
    adapter.write_text('#include <stdint.h>\ntypedef uint8_t(*R)(uint16_t);typedef void(*W)(uint16_t,uint8_t);static R r;static W w;void init(R a,W b){r=a;w=b;}uint8_t jm_xread(uint16_t a){return r(a);}void jm_xwrite(uint16_t a,uint8_t b){w(a,b);}\n')
    subprocess.run(opts+[str(pathlib.Path(__file__).with_name('jm_w2_nested_descriptor24.c')),str(adapter),'-o',str(td/'model.so')],check=True)
    ref=C.CDLL(str(td/'ref.so'));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    model=C.CDLL(str(td/'model.so'));RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8)
    model.init.argtypes=[RX,WX];model.init.restype=None
    model.jm_nested_response_finish.argtypes=[C.POINTER(Nested)];model.jm_nested_response_finish.restype=C.c_uint8
    model.jm_long_descriptor_prefix.argtypes=[C.POINTER(Prefix)];model.jm_long_descriptor_prefix.restype=None
    def cpu(bank,psw,ie,pc):
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65]
        cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.pc=pc;v.code=cb;v.code_size=len(code)
        for k,z in ((0x81,0x6f),(0xd0,psw),(0xa8,ie),(0xe8,0x12),(0x86,0)):v.put(k,z)
        return v,cb
    def run(v,end,tr,limit=5000):
        global steps
        for _ in range(limit):
            if v.pc==end:return
            pc=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(hex(pc),rc,tr[-5:]);steps+=1
        raise AssertionError(('instruction_limit',hex(v.pc),hex(end)))
    for bank,psw,ie,flag,initial_carry,callback in itertools.product(range(2),(0,8,16,24),(0,0x81),(0,2),(0,1),(0x673a,0xd252,0xd297)):
        v,cb=cpu(bank,psw|(initial_carry<<7),ie,0xd228)
        for a,z in ((0x54,callback>>8),(0x55,callback&255),(0x5c,0x42),(0x5d,0x24),(0x22,flag)):v.put(a,z)
        v.push_pc(0xffff);orig_sp=v.get(0x81);tr=[]
        @R
        def rd(_,a,p):raise AssertionError(('unexpected MOVX',a))
        @W
        def wr(_,a,z):raise AssertionError(('unexpected MOVX',a,z))
        v.xread=rd;v.xwrite=wr
        run(v,0xffff,tr)
        state=Nested(0x4224,callback,0xbeef,flag,initial_carry)
        assert model.jm_nested_response_finish(C.byref(state))==1
        got_ptr=(v.get(0x5c)<<8)|v.get(0x5d)
        got_saved=(v.get(0x52)<<8)|v.get(0x53)
        assert (got_ptr,got_saved,v.get(0x22),v.get(0xd0)>>7)==(state.foreground,state.saved_response,state.flag22,state.carry),(hex(callback),flag,got_ptr,got_saved)
        assert v.get(0x81)==(orig_sp-2)&255 and v.get(0xa8)==ie and v.get(0xe8)==0x12 and v.get(0x86)==0
        assert (v.get(0x83)<<8)|v.get(0x82)==callback
        counts['nested_indirect']=counts.get('nested_indirect',0)+1
    seeds=(0,1,0x5a,0xff,0x80,0x37)
    for bank,psw,ie,secondary,seed in itertools.product(range(2),(0,8,16,24),(0,0x81),(0,1),seeds):
        v,cb=cpu(bank,psw,ie,0x673b);v.put(0x20,4 if secondary else 0)
        m={0x4c07+i:(seed+37*i)&255 for i in range(4)}
        m.update({0x6318+i:0xa5 for i in range(4)})
        m.update({0x638c+i:0x5a for i in range(4)})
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
        original_sp=v.get(0x81); target=0x67b5 if secondary else 0x674b
        run(v,target,tr)
        state=Prefix(0,secondary);model.jm_long_descriptor_prefix(C.byref(state))
        assert state.next==target
        assert not missing and tr==tm and m==mm,(secondary,seed,tr,tm,missing)
        assert v.get(0x81)==original_sp and v.get(0xa8)==ie and v.get(0x86)==0
        assert (v.get(0x82),v.get(0x83),v.get(0x84),v.get(0x85))==(0x1c,0x63,0x0b,0x4c)
        assert v.get(0x20)==(4 if secondary else 0)
        reads+=sum(x[0]=='r' for x in tr);writes+=sum(x[0]=='w' for x in tr)
        key='secondary_copy' if secondary else 'primary_copy';counts[key]=counts.get(key,0)+1
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'scope':'0xD228 indirect callback with three original trivial callback bodies, 0x673B source-to-descriptor prefix until 0x674B or 0x67B5; no further controller transfer'},sort_keys=True,indent=2))
