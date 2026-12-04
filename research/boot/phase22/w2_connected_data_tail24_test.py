#!/usr/bin/env python3
"""Same-CPU data-route preparation into D228 indirect callback or 673B descriptor prefix.
Original W2 generated C and semantic callbacks; no real peripheral or USB delivery.
"""
import ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
class Data(C.Structure):
    _fields_=[('foreground',C.c_uint16)]+[(s,C.c_uint8) for s in ('status','error','logical','flag20','flag22','flag24','ie','e8')]
class Nested(C.Structure):
    _fields_=[('foreground',C.c_uint16),('response',C.c_uint16),('saved_response',C.c_uint16),('flag22',C.c_uint8),('carry',C.c_uint8)]
class Prefix(C.Structure):
    _fields_=[('next',C.c_uint16),('secondary',C.c_uint8)]
counts={};steps=reads=writes=turns=0
with tempfile.TemporaryDirectory() as td:
    td=pathlib.Path(td);opts=['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared']
    subprocess.run(opts+['-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(td/'ref.so')],check=True)
    adapter=td/'adapter.c';adapter.write_text('#include <stdint.h>\ntypedef uint8_t(*R)(uint16_t);typedef void(*W)(uint16_t,uint8_t);static R r;static W w;void init(R a,W b){r=a;w=b;}uint8_t jm_xread(uint16_t a){return r(a);}void jm_xwrite(uint16_t a,uint8_t b){w(a,b);}\n')
    subprocess.run(opts+[str(pathlib.Path(__file__).with_name(x)) for x in ('jm_w2_nested_descriptor24.c','jm_w2_data_prepare24.c')]+[str(adapter),'-o',str(td/'model.so')],check=True)
    ref=C.CDLL(str(td/'ref.so'));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    model=C.CDLL(str(td/'model.so'));RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8)
    model.init.argtypes=[RX,WX];model.init.restype=None
    model.jm_data_prepare_turn.argtypes=[C.POINTER(Data)];model.jm_data_prepare_turn.restype=None
    model.jm_nested_response_finish.argtypes=[C.POINTER(Nested)];model.jm_nested_response_finish.restype=C.c_uint8
    model.jm_long_descriptor_prefix.argtypes=[C.POINTER(Prefix)];model.jm_long_descriptor_prefix.restype=None
    for bank,psw,direction,flag,status,flag11,callback in itertools.product(range(2),(0,8,16,24),(0,1),(0,4),(5,10,14,15),(0,2),(0xd252,0xd297)):
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65]
        cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.code=cb;v.code_size=len(code)
        entry=0x7ff5 if direction else 0xcc0f
        reg={0x81:0x6f,0xd0:psw,0xa8:0x81,0xe8:0x12,0x86:0,0x20:direction|flag,0x22:0x20|flag11,0x24:0xa5,0x40:2,0x41:status,0x42:0,0x5c:entry>>8,0x5d:entry&255,0x54:callback>>8,0x55:callback&255}
        for k,z in reg.items():v.put(k,z)
        m={0x50e5:1,0x006b:0x80,0x35d1:0x12,0x35d2:0x34,0x0082:0xff,0x341c:1,0x341d:0x23,0x341e:0x11,0x341f:0x22,0x3420:0x33,0x3421:0x44,0x4c07:0x78,0x4c08:0x56,0x4c09:0x34,0x4c0a:0x12,0x4b0c:0xff}
        m.update({0x6318+i:0xa5 for i in range(4)});m.update({0x638c+i:0x5a for i in range(4)})
        mm=dict(m);tr=[];tm=[];missing=[]
        @R
        def rd(_,a,p):
            if a not in m:missing.append((hex(v.pc),hex(a)));return 1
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
        state=Data(entry,status,0,2,direction|flag,0x20|flag11,0xa5,0x81,0x12)
        def run(pc,stop=0xffff):
            global steps,turns,reads,writes
            tr.clear();tm.clear();v.pc=pc
            if stop==0xffff:v.push_pc(0xffff)
            for i in range(6000):
                if v.pc==stop:break
                a=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(hex(a),rc,missing,tr[-5:]);steps+=1
            else:raise AssertionError(('limit',hex(v.pc),hex(stop)))
            turns+=1
        def match():
            global reads,writes
            assert not missing and tr==tm and m==mm,(direction,flag,status,flag11,hex(v.pc),tr[-8:],tm[-8:],missing)
            reads+=sum(x[0]=='r' for x in tr);writes+=sum(x[0]=='w' for x in tr)
        run(entry);model.jm_data_prepare_turn(C.byref(state));match()
        assert (v.get(0x5c)<<8|v.get(0x5d),v.get(0x22),v.get(0x20),v.get(0x24),v.get(0xa8),v.get(0xe8))==(state.foreground,state.flag22,state.flag20,state.flag24,state.ie,state.e8)
        if not direction:
            assert state.foreground==0x9530
            run(0x9530);model.jm_data_prepare_turn(C.byref(state));match();assert state.foreground==0x9530
            m[0x006b]=mm[0x006b]=0x80
            run(0x9530);model.jm_data_prepare_turn(C.byref(state));match()
        assert state.foreground==(0xd228 if status in (5,10) else 0x673b)
        if status in (5,10):
            run(0xd228)
            sub=Nested(state.foreground,callback,0xbeef,state.flag22,(psw>>7)&1)
            assert model.jm_nested_response_finish(C.byref(sub))==1
            assert (v.get(0x5c)<<8|v.get(0x5d),v.get(0x52)<<8|v.get(0x53),v.get(0x22),v.get(0xd0)>>7)==(sub.foreground,sub.saved_response,sub.flag22,sub.carry)
            assert not tr and state.foreground==0xd228
            key='length_indirect'
        else:
            secondary=bool(flag);target=0x67b5 if secondary else 0x674b
            run(0x673b,target)
            pre=Prefix(0,secondary);model.jm_long_descriptor_prefix(C.byref(pre));match()
            assert pre.next==target
            assert bytes(m[0x6318+i] for i in range(4))==bytes(m[0x4c07+i] for i in range(4))
            assert bytes(m[0x638c+i] for i in range(4))==(bytes(m[0x4c07+i] for i in range(4)) if secondary else b'ZZZZ')
            key='long_secondary' if secondary else 'long_primary'
        assert v.get(0x81)==0x6f and v.get(0x86)==0
        counts[key]=counts.get(key,0)+1
print(json.dumps({'cases':counts,'connected_cases':sum(counts.values()),'callback_segments':turns,'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'scope':'Same CPU original 7FF5/CC0F/9530 data preparation into D228 indirect callback or bounded 673B descriptor copy; no hardware transfer or complete status delivery'},sort_keys=True,indent=2))
