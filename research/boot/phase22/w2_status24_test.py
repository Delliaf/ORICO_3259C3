#!/usr/bin/env python3
"""W2 status preparation differential, stable memory and explicit observations.
Owner-local original reference; no endpoint operations or device access.
"""
import ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
sys.path.insert(0,str(root/"phase14"))
from test_lift import CPU,R,W
lift=root/"phase15/out/w2_lift_LOCAL.c"
assert hashlib.sha256(lift.read_bytes()).hexdigest()=="449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463"
class Status(C.Structure):
    _fields_=[("foreground",C.c_uint16),("logical",C.c_uint8),("error",C.c_uint8),("flag20",C.c_uint8),("flag24",C.c_uint8)]
counts={};steps=reads=writes=0
with tempfile.TemporaryDirectory() as td:
    td=pathlib.Path(td)
    flags=["gcc","-std=c11","-O0","-Wall","-Wextra","-Werror","-fPIC","-shared"]
    subprocess.run(flags+["-I"+str(root/"phase14"),"-I"+str(root/"phase15"),str(lift),"-o",str(td/"ref.so")],check=True)
    adapter=td/"adapter.c"
    adapter.write_text("#include <stdint.h>\ntypedef uint8_t(*R)(uint16_t);typedef void(*W)(uint16_t,uint8_t);static R r;static W w;void init(R a,W b){r=a;w=b;}uint8_t jm_xread(uint16_t a){return r(a);}void jm_xwrite(uint16_t a,uint8_t b){w(a,b);}\n")
    adapter.write_text(adapter.read_text()+"\nstatic R code;void code_init(R c){code=c;}uint8_t jm_cread(uint16_t a){return code(a);}\n")
    subprocess.run(flags+[str(pathlib.Path(__file__).with_name("jm_w2_status24.c")),str(pathlib.Path(__file__).with_name("jm_w2_foreground24.c")),str(adapter),"-o",str(td/"model.so")],check=True)
    ref=C.CDLL(str(td/"ref.so"));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    model=C.CDLL(str(td/"model.so"));RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8)
    model.init.argtypes=[RX,WX];model.init.restype=None
    model.code_init.argtypes=[RX];model.code_init.restype=None
    model.jm_status_prepare.argtypes=[C.POINTER(Status)];model.jm_status_prepare.restype=C.c_uint8
    for bank,psw,direction,logical,sense,error,flag2,flag25,phase,gate in ((b,p,d,l,e,err,f,g,h,q) for b,p,d,l,e,err,f,g,h in itertools.product(range(2),(0,8,16,24),(0,1),(0,2,15),(0,4,0x37),(0,1),(0,4),(0,0x20),(0,1)) for q in ("ready", "wait_data", "wait_status", "busy_first", "busy_second", "busy_third") if q=="ready" or (l==0 and e==0 and err==0 and f==0 and g==0 and h==0)):
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65];cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.pc=0xa58d;v.code=cb;v.code_size=len(code)
        st=Status(0xa58d,logical,error,direction|flag2,0x40|flag25)
        for k,z in ((0x81,0x6f),(0xd0,psw),(0xa8,0x81),(0xe8,0x12),(0x40,logical),(0x42,error),(0x41,4),(0x20,st.flag20),(0x24,st.flag24),(0x5c,0xa5),(0x5d,0x8d)):v.put(k,z)
        a={0x50e5:0 if gate=="wait_data" else 1,0x006b:0 if gate=="wait_data" else 0x80,0x50e6:0 if gate=="wait_status" else 8,0x007b:0 if gate=="wait_status" else 1,0x7026:int(gate=="busy_first"),0x6387:int(gate=="busy_second"),0x714c:int(gate=="busy_third"),0x0082:0xff,0x35d1:0x12,0x35d2:0x34,0x3488+logical:sense,0x4b0c:0xff,0x781b:0x20 if phase else 0x1b,0x780d:0x40,0x41e5:0 if phase else 3,0x780c:2 if phase else 0,**{0x4c0b+i:i+0x21 for i in range(8)}}
        b=dict(a);tr=[];tm=[];missing=[]
        @R
        def rd(_,addr,p):
            if addr not in a:missing.append((v.pc,addr));return 1
            p[0]=a[addr];tr.append(('r',addr,p[0]));return 0
        @W
        def wr(_,addr,value):a[addr]=value;tr.append(('w',addr,value));return 0
        @RX
        def mr(addr):
            if addr not in b:missing.append(('model',addr));return 0
            value=b[addr];tm.append(('r',addr,value));return value
        @WX
        def mw(addr,value):b[addr]=value;tm.append(('w',addr,value))
        @RX
        def cr(addr):return code[addr]
        v.xread=rd;v.xwrite=wr;model.init(mr,mw);model.code_init(cr)
        v.push_pc(0xffff)
        for _ in range(20000):
            if v.pc==0xffff:break
            pc=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(hex(pc),rc,missing,tr[-5:]);steps+=1
        else:raise AssertionError(('limit',hex(v.pc)))
        actual=model.jm_status_prepare(C.byref(st));assert actual==int(gate=='ready')
        assert (v.get(0x5c)<<8|v.get(0x5d),v.get(0x40),v.get(0x42),v.get(0x20),v.get(0x24))==(st.foreground,st.logical,st.error,st.flag20,st.flag24)
        assert v.get(0x81)==0x6f and v.get(0xa8)==0x81 and v.get(0xe8)==0x12
        assert not missing and tr==tm and a==b,(gate,logical,sense,error, next(((i,x,y) for i,(x,y) in enumerate(zip(tr,tm)) if x!=y),None),len(tr),len(tm))
        if gate=='ready':
            assert a[0x4b16]==(2 if error else 0) and a[0x4b1f]==(18 if sense else 0) and a[0x78e0]==0x80
        counts[gate]=counts.get(gate,0)+1
        reads+=sum(x[0]=='r' for x in tr);writes+=sum(x[0]=='w' for x in tr)
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'scope':'A58D full bounded status preparation with stable memory and explicit immediate-ready observations; no physical transport'},sort_keys=True,indent=2))
