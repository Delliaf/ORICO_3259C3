#!/usr/bin/env python3
"""Bounded XDATA differential against pinned Phase15 W2 translation."""
import ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
cases=steps=reads=writes=0
with tempfile.TemporaryDirectory() as td:
    td=pathlib.Path(td);adapter=td/'adapter.c'
    adapter.write_text('''#include <stdint.h>
typedef uint8_t (*rfn)(uint16_t);typedef void (*wfn)(uint16_t,uint8_t);
static rfn rd;static wfn wr;
void init(rfn r,wfn w){rd=r;wr=w;}
uint8_t jm_xread(uint16_t a){return rd(a);}void jm_xwrite(uint16_t a,uint8_t b){wr(a,b);}
''')
    flags=['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared']
    subprocess.run(flags+['-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(td/'ref.so')],check=True)
    subprocess.run(flags+[str(pathlib.Path(__file__).with_name('jm_w2_identify_context23.c')),str(adapter),'-o',str(td/'model.so')],check=True)
    ref=C.CDLL(str(td/'ref.so'));model=C.CDLL(str(td/'model.so'));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8);model.init.argtypes=[RX,WX];model.jm_identify_context.restype=None
    for bank,psw,ctx,skip,bit,mode,limit in itertools.product(range(2),(0,8,16,24),(0,1,2,7,10,11,15,16,255),(0,1),(0,1),(0,1,2,3),(0,2,3,255)):
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65];cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.pc=0x190b;v.code=cb;v.code_size=len(code);v.put(0x81,0x6f);v.put(0xd0,psw);v.put(0xa8,0x80 if ctx&1 else 0);v.push_pc(0xffff)
        mem={0x3513:ctx,0x34f7:skip,0x3699:bit,0x7cff:mode,0x34a0:limit}
        mem.update({i:(i*17+ctx)&255 for i in range(0x3614,0x364e)})
        a=dict(mem);b=dict(mem);tr=[];tm=[]
        @R
        def rd(_,addr,p):tr.append(('r',addr));p[0]=a.get(addr,0);return 0
        @W
        def wr(_,addr,value):tr.append(('w',addr,value));a[addr]=value;return 0
        @RX
        def mr(addr):tm.append(('r',addr));return b.get(addr,0)
        @WX
        def mw(addr,value):tm.append(('w',addr,value));b[addr]=value
        v.xread=rd;v.xwrite=wr;model.init(mr,mw);model.jm_identify_context()
        for i in range(3000):
            if v.pc==0x1992:break
            rc=ref.w2_step(C.byref(v));assert rc==0,(hex(v.pc),rc);steps+=1
        else:raise AssertionError(('limit',hex(v.pc)))
        assert tr==tm and a==b,(bank,psw,ctx,skip,bit,mode,limit,next(((x,y) for x,y in zip(tr,tm) if x!=y),None),len(tr),len(tm))
        assert v.get(0x81)==0x71 and v.get(0xa8)==(0x80 if ctx&1 else 0) and v.get(0x86)==0
        cases+=1;reads+=sum(t[0]=='r' for t in tr);writes+=sum(t[0]=='w' for t in tr)
print(json.dumps({'cases':cases,'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'scope':'host XDATA differential 190B..1992; no physical success'},sort_keys=True,indent=2))
