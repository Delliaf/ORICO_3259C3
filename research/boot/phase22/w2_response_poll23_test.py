#!/usr/bin/env python3
"""Bounded original W2 response polling and guard differential.
Owner-local inputs only; no physical access or target execution.
"""
import ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
counts={};steps=reads=writes=events=0
class State(C.Structure):
    _fields_=[("next",C.c_uint16)]+[(k,C.c_uint8) for k in ("state","f22","f20","ie","e8","f21","s6e","s6f")]
with tempfile.TemporaryDirectory() as td:
    lib=pathlib.Path(td)/'ref.so'
    subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(lib)],check=True)
    adapter=pathlib.Path(td)/'adapter.c'
    adapter.write_text('#include <stdint.h>\ntypedef uint8_t(*R)(uint16_t);typedef void(*W)(uint16_t,uint8_t);static R r;static W w;void init(R a,W b){r=a;w=b;}uint8_t jm_xread(uint16_t a){return r(a);}void jm_xwrite(uint16_t a,uint8_t b){w(a,b);}')
    subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared',str(pathlib.Path(__file__).with_name('jm_w2_response_poll23.c')),str(adapter),'-o',str(pathlib.Path(td)/'model.so')],check=True)
    model=C.CDLL(str(pathlib.Path(td)/'model.so'));RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8);model.init.argtypes=[RX,WX];model.jm_poll_response.argtypes=[C.POINTER(State),C.c_uint16];model.jm_poll_response.restype=None;model.jm_guard.argtypes=[C.POINTER(State),C.c_uint8,C.c_uint8];model.jm_guard.restype=None
    ref=C.CDLL(str(lib));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    for bank in range(2):
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65];cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        def run(entry,stop,mem,regs,readback=None):
            global steps,reads,writes,events
            v=CPU();v.pc=entry;v.code=cb;v.code_size=len(code);v.put(0x81,0x6f)
            for k,val in regs.items():v.put(k,val)
            v.push_pc(0xffff);m=dict(mem);tr=[];tx=[]
            @R
            def rd(_,a,p):tr.append(('r',a));p[0]=readback if a==0x7cfc and readback is not None else m.get(a,0);return 0
            @W
            def wr(_,a,val):tr.append(('w',a,val));m[a]=val;return 0
            v.xread=rd;v.xwrite=wr
            for i in range(100000):
                if v.pc in (stop,0xffff):break
                if v.pc==0xdcd9:
                    assert not v.get(0x98)&2
                    v.put(0x98,v.get(0x98)|2);events+=1
                pc=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(hex(pc),rc);steps+=1
                if pc==0xdce1:tx.append(v.get(0x99))
            else:raise AssertionError(('limit',hex(v.pc)))
            assert v.pc==stop,(hex(v.pc),hex(stop))
            reads+=sum(t[0]=='r' for t in tr);writes+=sum(t[0]=='w' for t in tr)
            return v,m,tr,tx
        def count(name):counts[name]=counts.get(name,0)+1
        fields=(0x46,0x22,0x20,0xa8,0xe8,0x21,0x6e,0x6f)
        def compare(entry,mem,regs,guard=None):
            a=dict(mem);tr=[]
            @RX
            def rd(addr):tr.append(('r',addr));return a.get(addr,0)
            @WX
            def wr(addr,val):tr.append(('w',addr,val));a[addr]=val
            model.init(rd,wr);s=State(0xdead,*[regs[k] for k in fields])
            if guard is None:model.jm_poll_response(C.byref(s),entry)
            else:model.jm_guard(C.byref(s),*guard)
            v,m,reftr,tx=run(entry,0xffff,mem,regs)
            assert tr==reftr and a==m and not tx,(hex(entry),tr,reftr)
            assert (v.get(0x54)<<8|v.get(0x55))==s.next
            assert [v.get(k) for k in fields]==[getattr(s,n) for n,_ in State._fields_[1:]],(hex(entry),regs,[v.get(k) for k in fields],[getattr(s,n) for n,_ in State._fields_[1:]])
            assert v.get(0x81)==0x6f
            count(f'{entry:04X}')
        def regs(psw,ie,e8,f21,f20,f22):
            return {0xd0:psw,0x46:1,0x22:f22,0x20:f20,0xa8:ie,0xe8:e8,0x21:f21,0x6e:0xa5,0x6f:0x5a,0x54:0xde,0x55:0xad}
        for psw,ie,e8,f21,f20 in itertools.product((0,8,16,24),(0,1,128,255),(0,2,255),(0,1,7,8,15),(0,0x10,0x20,0x30,255)):
            for entry,guard in ((0xd49f,(0,1)),(0xd713,(0,0)),(0xd4b3,(1,1)),(0xd724,(1,0))):
                compare(entry,{},regs(psw,ie,e8,f21,f20,0),guard)
        for psw,entry,ready,timer,transport,owner,guard in itertools.product((0,8,16,24),(0xc37f,0xc5c0,0xc5e8),(0,1,128,255),(0,1,255),(0,1),(0,0x40),(0,1)):
            mem={0x7026:ready,0x502e:ready,0x008b:ready,0x7e1b:timer,0x350b:0x81,0x350c:0x42,0x342a:0xc1,0x342b:0x23,0x502d:0x12,0x502c:0x34,0x0089:0x56,0x0088:0x78}
            compare(entry,mem,regs(psw,0xff,0x12,guard,transport|0x30,owner))
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'scope':'host logical differential; no interrupt delivery or physical transfer'},sort_keys=True,indent=2))
