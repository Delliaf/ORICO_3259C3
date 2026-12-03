#!/usr/bin/env python3
"""Bounded original W2 response dispatcher and finalize differential.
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
    _fields_=[("next",C.c_uint16)]+[(k,C.c_uint8) for k in ("state","mode","owner","flag22","flag20","flag21","flag2e","status")]
with tempfile.TemporaryDirectory() as td:
    lib=pathlib.Path(td)/'ref.so'
    subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(lib)],check=True)
    adapter=pathlib.Path(td)/'adapter.c'
    adapter.write_text('#include <stdint.h>\ntypedef uint8_t(*R)(uint16_t);typedef void(*W)(uint16_t,uint8_t);static R r;static W w;void init(R a,W b){r=a;w=b;}uint8_t jm_xread(uint16_t a){return r(a);}void jm_xwrite(uint16_t a,uint8_t b){w(a,b);}')
    subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared',str(pathlib.Path(__file__).with_name('jm_w2_response_dispatch23.c')),str(adapter),'-o',str(pathlib.Path(td)/'model.so')],check=True)
    model=C.CDLL(str(pathlib.Path(td)/'model.so'));RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8);model.init.argtypes=[RX,WX];model.jm_response_dispatch.argtypes=[C.POINTER(State)];model.jm_response_dispatch.restype=C.c_uint8;model.jm_response_finalize.argtypes=[C.POINTER(State)];model.jm_response_finalize.restype=None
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
        def compare(entry,mem,regs):
            a=dict(mem);tr=[]
            @RX
            def rd(addr):tr.append(('r',addr));return a.get(addr,0)
            @WX
            def wr(addr,val):tr.append(('w',addr,val));a[addr]=val
            model.init(rd,wr);s=State(0xdead,*[regs[k] for k in (0x46,0x42,0x40,0x22,0x20,0x21,0x2e,0x41)])
            if entry==0x5db6:delegated=model.jm_response_dispatch(C.byref(s))
            else:model.jm_response_finalize(C.byref(s));delegated=0
            v,m,reftr,tx=run(entry,0x8e1f if delegated else 0xffff,mem,regs)
            assert tr==reftr and a==m and not tx,(hex(entry),regs,tr,reftr)
            assert v.get(0x54)<<8|v.get(0x55)==s.next,(regs,s.next,v.get(0x54),v.get(0x55))
            assert [v.get(k) for k in (0x46,0x42,0x40,0x22,0x20,0x2e,0x41)]==[s.state,s.mode,s.owner,s.flag22,s.flag20,s.flag2e,s.status],(regs,s.state,v.get(0x46))
            count('dispatch_delegated' if delegated else 'dispatch' if entry==0x5db6 else 'finalize')
        # Every state, with explicit synthetic guard and transport combinations.
        for psw,state in itertools.product((0,8,16,24),range(256)):
            regs={0xd0:psw,0x46:state,0x42:0,0x40:1,0x22:0x50,0x20:0,0x21:0,0x2e:0x10,0x41:0x55,0x54:0xde,0x55:0xad}
            compare(0x5db6,{2:0x10,0x342a:0xc1,0x342b:0x23,0x341c:0x12,0x341d:0x34,0x350b:0x81},regs)
        for psw,state,f22,f20,f21,f2e,ready in itertools.product((0,8,16,24),range(1,12),(0,0x10,0x40,0x50),(0,1,0x40),(0,0x80),(0,1,8,0x10),(0,0x10)):
            regs={0xd0:psw,0x46:state,0x42:0,0x40:1,0x22:f22,0x20:f20,0x21:f21,0x2e:f2e,0x41:0x55,0x54:0xde,0x55:0xad}
            compare(0x5db6,{2:ready,0x342a:0xc1,0x342b:0x23,0x341c:0x12,0x341d:0x34,0x350b:0x81},regs)
        for psw,mode,owner,f22 in itertools.product((0,8,16,24),(0,1,255),(0,1,14,15,255),(0,0x52,255)):
            regs={0xd0:psw,0x46:11,0x42:mode,0x40:owner,0x22:f22,0x20:0,0x21:0,0x2e:0,0x41:0x55,0x54:0xde,0x55:0xad}
            compare(0xdf45,{0x3488+owner:0xa5,0x3456:0x12,0x3508:0x34},regs)
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'scope':'host logical differential; 8E1F delegated, IRQ and physical transfer not modeled'},sort_keys=True,indent=2))
