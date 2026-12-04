#!/usr/bin/env python3
"""Linked host C vs original same-CPU extended response callback steps."""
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
class Extended(C.Structure):
    _fields_=[('p',Pipeline),('sata',C.c_uint16),('route_owner',C.c_uint8)]
counts={};steps=reads=writes=turns=0
src=pathlib.Path(__file__).parent
with tempfile.TemporaryDirectory() as td:
    td=pathlib.Path(td);flags=['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared']
    subprocess.run(flags+['-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(td/'ref.so')],check=True)
    adapter=td/'adapter.c';adapter.write_text('#include <stdint.h>\ntypedef uint8_t(*R)(uint16_t);typedef void(*W)(uint16_t,uint8_t);static R r;static W w;void init(R a,W b){r=a;w=b;}uint8_t jm_xread(uint16_t a){return r(a);}void jm_xwrite(uint16_t a,uint8_t b){w(a,b);}')
    subprocess.run(flags+[str(src/('jm_w2_response_'+n+'23.c')) for n in ('dispatch','poll','complete','pipeline','route','extended')]+[str(adapter),'-o',str(td/'model.so')],check=True)
    ref=C.CDLL(str(td/'ref.so'));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    model=C.CDLL(str(td/'model.so'));RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8);model.init.argtypes=[RX,WX];model.jm_extended_step.argtypes=[C.POINTER(Extended)];model.jm_extended_step.restype=C.c_uint8
    for bank,psw,entry,state,variant,flags,transport in itertools.product(range(2),(0,8,16,24),(0x5db6,0x81b0,0xc354,0xceed,0xdda4),range(3,12),range(6),(0,0x10,0x40,0x50,0x51),(0,1)):
        if entry==0xc354 and state!=3 or entry==0xceed and state!=10 or entry==0xdda4 and state!=11:continue
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65];cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.code=cb;v.code_size=len(code);v.put(0x81,0x6f);v.put(0xd0,psw)
        keys=(0x46,0x42,0x40,0x22,0x20,0x21,0x2e,0x41)
        initial=[state,0,1 if variant<4 else 15,flags,transport|0x30,1 if variant&1 else 0,0,0x55]
        for k,z in zip(keys,initial):v.put(k,z)
        for k,z in ((0xa8,0x81),(0xe8,0x12),(0x6e,0xa5),(0x6f,0x5a),(0x54,entry>>8),(0x55,entry&255),(0x6c,0xbe),(0x6d,0xef),(0x43,2)):v.put(k,z)
        x=Extended(Pipeline(Response(entry,*initial),0x81,0x12,0xa5,0x5a),0xbeef,2)
        a={0x342a:0xdf,0x342b:0x5e,0x350b:1,0x350c:4,0x7e21:variant&1,0x7c20:variant&1,0x4ff9:variant,0x3459:variant,0x4c05:variant,0x70c0:2 if variant==2 else 0,0x7054:0xff,0x7055:0xff,0x7056:0xff,0x7059:0xff,0x705a:0xff};b=dict(a);tr=[];tm=[]
        @R
        def rd(_,addr,p):tr.append(('r',addr));p[0]=a.get(addr,0);return 0
        @W
        def wr(_,addr,value):tr.append(('w',addr,value));a[addr]=value;return 0
        @RX
        def mr(addr):tm.append(('r',addr));return b.get(addr,0)
        @WX
        def mw(addr,value):tm.append(('w',addr,value));b[addr]=value
        v.xread=rd;v.xwrite=wr;model.init(mr,mw);v.pc=entry;v.push_pc(0xffff)
        assert model.jm_extended_step(C.byref(x))==0
        for i in range(5000):
            if v.pc==0xffff:break
            pc=v.pc;assert ref.w2_step(C.byref(v))==0,hex(pc);steps+=1
        else:raise AssertionError(('limit',hex(v.pc)))
        p=x.p;s=p.response
        assert tr==tm and a==b,(hex(entry),state,variant,flags,transport,tr,tm)
        assert v.get(0x81)==0x6f and (v.get(0x54)<<8|v.get(0x55),v.get(0x6c)<<8|v.get(0x6d))==(s.next,x.sata),(hex(entry),state,variant,flags)
        assert [v.get(k) for k in keys]==[getattr(s,k) for k,_ in Response._fields_[1:]],(hex(entry),state,variant,flags,[v.get(k) for k in keys],[getattr(s,k) for k,_ in Response._fields_[1:]])
        assert [v.get(k) for k in (0xa8,0xe8,0x6e,0x6f)]==[p.ie,p.e8,p.s6e,p.s6f]
        turns+=1;reads+=sum(t[0]=='r' for t in tr);writes+=sum(t[0]=='w' for t in tr);key=f'{entry:04X}';counts[key]=counts.get(key,0)+1
print(json.dumps({'cases':counts,'total_cases':turns,'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'scope':'linked host differential; single callback, no physical bus or scheduler'},sort_keys=True,indent=2))
