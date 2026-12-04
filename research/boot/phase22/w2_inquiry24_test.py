#!/usr/bin/env python3
"""Original-equivalence host test for bounded read-only B1 inquiry and CDB control."""
import ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
class State(C.Structure):
    _fields_=[(x,C.c_uint8) for x in ('logical','mapped','count','mode','status','error')]
counts={};steps=reads=writes=0
with tempfile.TemporaryDirectory() as td:
    td=pathlib.Path(td);flags=['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared']
    subprocess.run(flags+['-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(td/'ref.so')],check=True)
    adapter=td/'adapter.c';adapter.write_text('#include <stdint.h>\ntypedef uint8_t(*R)(uint16_t);typedef void(*W)(uint16_t,uint8_t);static R r;static W w;void init(R a,W b){r=a;w=b;}uint8_t jm_xread(uint16_t a){return r(a);}void jm_xwrite(uint16_t a,uint8_t v){w(a,v);}')
    subprocess.run(flags+[str(pathlib.Path(__file__).with_name('jm_w2_inquiry24.c')),str(adapter),'-o',str(td/'model.so')],check=True)
    ref=C.CDLL(str(td/'ref.so'));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    model=C.CDLL(str(td/'model.so'));RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8);model.init.argtypes=[RX,WX];model.jm_inquiry_b1.argtypes=[C.POINTER(State)];model.jm_inquiry_b1.restype=None;model.jm_cdb_control.argtypes=[C.POINTER(State),C.c_uint8];model.jm_cdb_control.restype=C.c_uint8
    for bank,psw in itertools.product(range(2),(0,8,16,24)):
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65];cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        def compare(entry,st,mem,offset=None):
            global steps,reads,writes
            v=CPU();v.code=cb;v.code_size=len(code);v.pc=entry
            for a,x in ((0x81,0x6f),(0xd0,psw),(0xa8,0x81),(0xe8,0x12),(0x40,st.logical),(0x43,st.mapped),(0x44,st.count),(0x47,st.mode),(0x41,st.status),(0x42,st.error)):v.put(a,x)
            if offset is not None:v.iram[psw+7]=offset
            v.push_pc(0xffff);a=dict(mem);b=dict(mem);tr=[];tm=[]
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
            v.xread=rd;v.xwrite=wr;model.init(mr,mw)
            if offset is None:model.jm_inquiry_b1(C.byref(st));ret=None
            else:ret=model.jm_cdb_control(C.byref(st),offset)
            for _ in range(5000):
                if v.pc==0xffff:break
                pc=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(hex(pc),rc);steps+=1
            else:raise AssertionError('step limit')
            assert tr==tm,(entry,st.logical,st.count,[(x,y) for x,y in itertools.zip_longest(tr,tm) if x!=y][:5])
            assert a==b and v.get(0x41)==st.status and v.get(0x42)==st.error
            assert v.get(0x40)==st.logical and v.get(0x43)==st.mapped and v.get(0x81)==0x6f and v.get(0xa8)==0x81 and v.get(0xe8)==0x12
            if ret is not None:assert v.get(0xd0)>>7==ret
            reads+=sum(x[0]=='r' for x in tr);writes+=sum(x[0]=='w' for x in tr)
            return a,st
        # All CDB control offsets, three values, both sides of sense-slot bound.
        for off,logical,val in itertools.product(range(256),(0,14,15,255),(0,1,255)):
            st=State(logical,2,2,14,0xa5,0x5a);m={0x35df+off:val}
            compare(0xd283,st,m,off);counts['control']=counts.get('control',0)+1
        # Curated full entry matrix: allocation boundaries, invalid logical indices,
        # both mode paths, feature flag, and matching/different RPM pairs.
        for logical,count,mode,flag,request in itertools.product((0,1,2,3,14,15,255),(0,1,3),(0,14),(0,1),(0,1,63,64,65,65535)):
            st=State(logical,2,count,mode,0xa5,0x5a)
            m={0x35e4:0,0x35e0:1,0x35e1:0xb1,0x35e2:request>>8,0x35e3:request&255,0x341c:0,0x341d:0x71,0x3457:1,0x3458:2,0x3fa9+logical:flag,0x4c00:0x15,0x4c01:0x18,0x4c02:0x15,0x4c03:0x18 if flag else 0x19}
            m.update(dict.fromkeys(range(0x3a00,0x3b00),0xa5));m.setdefault(0x4c00+(2*logical&255),0x15);m.setdefault(0x4c01+(2*logical&255),0x18)
            out,state=compare(0x82d0,st,m);assert state.status==4
            if logical>=count:assert state.error==1 and out[0x3488+logical]==4 if logical<15 else state.error==1
            assert ((out[0x341c]<<8)|out[0x341d])==min(request,64 if logical<count else 0x71)
            counts['b1']=counts.get('b1',0)+1
        for control,flags in ((1,1),(255,1),(0,3),(0,0)):
            m={0x35e4:control,0x35e0:flags,0x35e1:0xb1};m.update(dict.fromkeys(range(0x3a00,0x3b00),0xa5))
            out,state=compare(0x82d0,State(0,2,1,14,0xa5,0x5a),m);assert state.status==3 and state.error==1
            counts['reject']=counts.get('reject',0)+1
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'scope':'host original-equivalence bounded CDB control and B1 inquiry; no USB transport or physical mapping'},sort_keys=True,indent=2))
