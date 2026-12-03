#!/usr/bin/env python3
"""Linked host C vs original same-CPU state-1/2 response callback chains."""
import ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
class Response(C.Structure):
    _fields_=[('next',C.c_uint16)]+[(k,C.c_uint8) for k in ('state','mode','owner','flag22','flag20','flag21','flag2e','status')]
class Pipeline(C.Structure):
    _fields_=[('response',Response)]+[(k,C.c_uint8) for k in ('ie','e8','s6e','s6f')]
counts={};steps=reads=writes=turns=0
src=pathlib.Path(__file__).parent
with tempfile.TemporaryDirectory() as td:
    td=pathlib.Path(td);flags=['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared']
    subprocess.run(flags+['-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(td/'ref.so')],check=True)
    adapter=td/'adapter.c';adapter.write_text('#include <stdint.h>\ntypedef uint8_t(*R)(uint16_t);typedef void(*W)(uint16_t,uint8_t);static R r;static W w;void init(R a,W b){r=a;w=b;}uint8_t jm_xread(uint16_t a){return r(a);}void jm_xwrite(uint16_t a,uint8_t b){w(a,b);}')
    subprocess.run(flags+[str(src/('jm_w2_response_'+n+'23.c')) for n in ('dispatch','poll','complete','pipeline')]+[str(adapter),'-o',str(td/'model.so')],check=True)
    ref=C.CDLL(str(td/'ref.so'));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    model=C.CDLL(str(td/'model.so'));RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8);model.init.argtypes=[RX,WX];model.jm_response_pipeline_step.argtypes=[C.POINTER(Pipeline)];model.jm_response_pipeline_step.restype=C.c_uint8
    for bank,psw,state,transport,resume,ie,fault in itertools.product(range(2),(0,8,16,24),(1,2),(0,1),(0,0x40),(0x7e,0xff),('success','reject','delay_timeout','ready_timeout','busy_timeout','delayed_ready')):
        if state==1 and fault=='ready_timeout':continue
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65];cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.code=cb;v.code_size=len(code);v.put(0x81,0x6f);v.put(0xd0,psw)
        keys=(0x46,0x42,0x40,0x22,0x20,0x21,0x2e,0x41)
        initial=[state,0,1,resume|(0 if fault in ('delay_timeout','delayed_ready') else 0x10),transport,0,0,0x55]
        for k,x in zip(keys,initial):v.put(k,x)
        for k,x in ((0xa8,ie),(0xe8,0x12),(0x6e,0xa5),(0x6f,0x5a),(0x54,0x5d),(0x55,0xb6)):v.put(k,x)
        s=Pipeline(Response(0x5db6,*initial),ie,0x12,0xa5,0x5a)
        a={2:0 if fault=='reject' else 0x10,0x3489:0xa5,0x350b:1,0x350c:4,0x3456:3,0x3508:7,0x342a:0xdf,0x342b:0x5e,0x341c:0x12,0x341d:0x34,0x502d:0x12,0x502c:0x34,0x0089:0x12,0x0088:0x34};b=dict(a);tr=[];tm=[]
        @R
        def rd(_,addr,p):tr.append(('r',addr));p[0]=a.get(addr,0);return 0
        @W
        def wr(_,addr,value):tr.append(('w',addr,value));a[addr]=value;return 0
        @RX
        def mr(addr):tm.append(('r',addr));return b.get(addr,0)
        @WX
        def mw(addr,value):tm.append(('w',addr,value));b[addr]=value
        v.xread=rd;v.xwrite=wr;model.init(mr,mw)
        def event(addr,value):a[addr]=value;b[addr]=value
        def step(expected):
            global steps,turns,reads,writes
            entry=s.response.next;assert (v.get(0x54)<<8|v.get(0x55))==entry
            tr.clear();tm.clear();v.pc=entry;v.push_pc(0xffff)
            assert model.jm_response_pipeline_step(C.byref(s))==0
            for i in range(5000):
                if v.pc==0xffff:break
                pc=v.pc;assert ref.w2_step(C.byref(v))==0,(hex(pc),fault);steps+=1
            else:raise AssertionError(('limit',hex(v.pc)))
            assert tr==tm and a==b,(fault,hex(entry),tr,tm)
            assert v.get(0x81)==0x6f and (v.get(0x54)<<8|v.get(0x55))==s.response.next==expected,(fault,hex(entry),hex(expected))
            assert [v.get(k) for k in keys]==[getattr(s.response,k) for k,_ in Response._fields_[1:]],(fault,hex(entry))
            assert [v.get(k) for k in (0xa8,0xe8,0x6e,0x6f)]==[s.ie,s.e8,s.s6e,s.s6f]
            turns+=1;reads+=sum(t[0]=='r' for t in tr);writes+=sum(t[0]=='w' for t in tr)
        if fault=='reject':
            step(0xdf45);step(0xdf5e);assert a[0x3489]==0 and a[0x350b]&(0x20 if state==1 else 0x40)
        elif fault=='delay_timeout':
            step(0x81b0);step(0x81b0);event(0x7e21,0);step(0xda1c);step(0xdf5f);assert a[0x3489]==0xa5 and a[0x350b]&0x10
        else:
            poll=0xc37f if state==1 else 0xc5c0 if transport else 0xc5e8
            if fault=='delayed_ready':
                step(0x81b0);step(0x81b0);v.put(0x22,v.get(0x22)|0x10);s.response.flag22|=0x10;event(2,0);step(poll)
            else:step(poll)
            if state==1:
                step(poll)
                if fault=='busy_timeout':event(0x7e1b,0);step(0xda1c)
                else:event(0x7026,0);step(0xdf5e if resume else 0xdf45)
            else:
                ready=0x502e if transport else 0x008b;event(ready,0);step(poll)
                if fault=='ready_timeout':event(0x7e1b,0);step(0xda1c)
                else:
                    event(ready,0x80);complete=0xbd50 if transport else 0xbd81;step(complete);step(complete)
                    if fault=='busy_timeout':event(0x7e1b,0);step(0xda1c)
                    else:event(0x5050 if transport else 0x008a,0);step(0xdf5e if resume else 0xdf45)
            if fault in ('ready_timeout','busy_timeout'):
                step(0xdf5f);assert a[0x3489]==0xa5 and bool(s.response.flag22&0x40)==bool(resume)
            elif not resume:step(0xdf5e);assert a[0x3489]==0
            else:assert a[0x3489]==0xa5
        assert s.ie==ie and s.e8==0x12 and not s.response.flag21&1
        step(s.response.next)
        key=f'{state}:{fault}';counts[key]=counts.get(key,0)+1
print(json.dumps({'cases':counts,'sessions':sum(counts.values()),'callback_turns':turns,'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'scope':'linked C and same-CPU original logical chain; explicit events, no real scheduler or physical transfer'},sort_keys=True,indent=2))
