#!/usr/bin/env python3
"""Bounded full ingress callback, exact reference vs semantic C ordered bus."""
import ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
class State(C.Structure):
    _fields_=[('foreground',C.c_uint16),('response',C.c_uint16)]+[(x,C.c_uint8) for x in ('logical','mapped','status','error','flag20','flag21','flag22','flag23','flag24')]+[('table',C.c_uint8*8)]
counts=steps=reads=writes=0
with tempfile.TemporaryDirectory() as td:
    td=pathlib.Path(td);flags=['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared']
    subprocess.run(flags+['-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(td/'ref.so')],check=True)
    adapter=td/'adapter.c';adapter.write_text('#include <stdint.h>\ntypedef uint8_t(*R)(uint16_t);typedef void(*W)(uint16_t,uint8_t);static R r;static W w;void init(R a,W b){r=a;w=b;}uint8_t jm_xread(uint16_t a){return r(a);}void jm_xwrite(uint16_t a,uint8_t v){w(a,v);}')
    subprocess.run(flags+[str(pathlib.Path(__file__).with_name('jm_w2_ingress24.c')),str(adapter),'-o',str(td/'model.so')],check=True)
    ref=C.CDLL(str(td/'ref.so'));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    model=C.CDLL(str(td/'model.so'));RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8);model.init.argtypes=[RX,WX];model.jm_ingress_select.argtypes=[C.POINTER(State)];model.jm_ingress_select.restype=None
    for bank,psw,index,low,gate,flag,seed in itertools.product(range(2),(0,8,16,24),range(8),(0,31),(0,16),(0,128),(0,255)):
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65];cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        assert code[0xde75:0xde7d]==bytes(1<<i for i in range(8)) and code[0xc092:0xc096]==bytes(4)
        st=State(0xa55a,0x5aa5,0xa5,0x5a,0xa5,0x5a,seed,(seed&127)|flag,seed,seed,seed,(C.c_uint8*8)(2,0,1,7,9,10,254,255))
        v=CPU();v.code=cb;v.code_size=len(code);v.pc=0x55d1
        addr=(0x40,0x43,0x41,0x42,0x20,0x21,0x22,0x23,0x24)
        keys=('logical','mapped','status','error','flag20','flag21','flag22','flag23','flag24')
        for a,x in ((0x81,0x6f),(0xd0,psw|(seed&128)),(0xa8,0x81),(0xe8,0x12),(0x5c,0xa5),(0x5d,0x5a),(0x54,0x5a),(0x55,0xa5)):v.put(a,x)
        for a,key in zip(addr,keys):v.put(a,getattr(st,key))
        for i,x in enumerate(st.table):v.put(0x4a+i,x)
        v.push_pc(0xffff);a={0x780d:(index<<5)|low,0x780c:gate,0x41f2:seed,0x7019:seed,0x5056:seed,0x5082:seed,**dict.fromkeys(range(0x341c,0x3422),0xa5),**dict.fromkeys(range(0x3498,0x349c),0xa5)};b=dict(a);tr=[];tm=[]
        @R
        def rd(_,addr,p):
            if addr not in a:return 1
            p[0]=a[addr];tr.append(('r',addr,p[0]));return 0
        @W
        def wr(_,addr,value):a[addr]=value;tr.append(('w',addr,value));return 0
        @RX
        def mr(addr):val=b[addr];tm.append(('r',addr,val));return val
        @WX
        def mw(addr,value):b[addr]=value;tm.append(('w',addr,value))
        v.xread=rd;v.xwrite=wr;model.init(mr,mw);model.jm_ingress_select(C.byref(st))
        for _ in range(5000):
            if v.pc==0xffff:break
            pc=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(hex(pc),rc);steps+=1
        else:raise AssertionError('step limit')
        assert tr==tm,(index,gate,flag,seed,[(x,y) for x,y in itertools.zip_longest(tr,tm) if x!=y][:8])
        assert a==b
        for x,key in zip(addr,keys):assert v.get(x)==getattr(st,key),(hex(x),key,v.get(x),getattr(st,key))
        assert (v.get(0x5c)<<8|v.get(0x5d))==st.foreground==0x7710 and (v.get(0x54)<<8|v.get(0x55))==st.response==0x7b0d
        assert v.get(0x81)==0x6f and v.get(0xa8)==0x81 and v.get(0xe8)==0x12
        assert st.logical==index and st.mapped==st.table[index]
        reads+=sum(x[0]=='r' for x in tr);writes+=sum(x[0]=='w' for x in tr);counts+=1
print(json.dumps({'cases':counts,'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'scope':'host original-equivalence from W2 55D1 through 5617 including command state initialization; no physical USB ingress'},sort_keys=True,indent=2))
