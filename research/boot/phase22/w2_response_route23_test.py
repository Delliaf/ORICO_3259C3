#!/usr/bin/env python3
"""Bounded original W2 response route selection differential.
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
    _fields_=[("response",C.c_uint16),("sata",C.c_uint16)]+[(k,C.c_uint8) for k in ("flags20","flags21","flags22","status","owner")]
with tempfile.TemporaryDirectory() as td:
    lib=pathlib.Path(td)/'ref.so'
    subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(lib)],check=True)
    adapter=pathlib.Path(td)/'adapter.c'
    adapter.write_text('#include <stdint.h>\ntypedef uint8_t(*R)(uint16_t);typedef void(*W)(uint16_t,uint8_t);static R r;static W w;void init(R a,W b){r=a;w=b;}uint8_t jm_xread(uint16_t a){return r(a);}void jm_xwrite(uint16_t a,uint8_t b){w(a,b);}')
    subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared',str(pathlib.Path(__file__).with_name('jm_w2_response_route23.c')),str(adapter),'-o',str(pathlib.Path(td)/'model.so')],check=True)
    model=C.CDLL(str(pathlib.Path(td)/'model.so'));RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8);model.init.argtypes=[RX,WX];model.jm_route_select.argtypes=[C.POINTER(State)];model.jm_route_select.restype=None;model.jm_route_check.argtypes=[C.POINTER(State)];model.jm_route_check.restype=C.c_uint8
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
        fields=(0x20,0x21,0x22,0x41,0x43)
        def compare(entry,mem,regs):
            a=dict(mem);tr=[]
            @RX
            def rd(addr):tr.append(('r',addr));return a.get(addr,0)
            @WX
            def wr(addr,val):tr.append(('w',addr,val));a[addr]=val
            model.init(rd,wr);s=State(0xdead,0xbeef,*[regs[k] for k in fields])
            if entry==0x8e1f:model.jm_route_select(C.byref(s))
            else:cy=model.jm_route_check(C.byref(s))
            v,m,reftr,tx=run(entry,0xffff,mem,regs)
            assert tr==reftr and a==m and not tx,(hex(entry),tr,reftr)
            assert (v.get(0x54)<<8|v.get(0x55),v.get(0x6c)<<8|v.get(0x6d))==(s.response,s.sata)
            assert [v.get(k) for k in fields]==[getattr(s,n) for n,_ in State._fields_[2:]],(hex(entry),regs,[v.get(k) for k in fields],[getattr(s,n) for n,_ in State._fields_[2:]])
            assert v.get(0x81)==0x6f and v.get(0xa8)==regs[0xa8]
            if entry==0xa0c2:assert bool(v.get(0xd0)&128)==bool(cy)
            count(f'{entry:04X}')
        def fixture(mode,status,seed):
            return {0x4c05:mode,0x70c0:status,**{0x35d8+i:(seed+i)&255 for i in range(4)},**{0x4c07+i:(seed+11+i)&255 for i in range(4)}}
        def regs(psw,ie,flags20,flags21,owner):
            return {0xd0:psw,0x20:flags20,0x21:flags21,0x22:0x42,0x41:0x55,0x43:owner,0xa8:ie,0x54:0xde,0x55:0xad,0x6c:0xbe,0x6d:0xef}
        # Full selector classification once per register bank; separate boundary matrix.
        for psw,mode in itertools.product((0,8,16,24),range(256)):
            compare(0x8e1f,fixture(mode,0,mode),regs(psw,0x81,0xa1,0,1))
        for psw,mode,status,flag,ie,owner in itertools.product((0,8,16,24),range(6),(0,1,2,255),(0,128),(0,0x81),(0,1,255)):
            compare(0x8e1f,fixture(mode,status,owner),regs(psw,ie,0xa1,flag,owner))
        for psw,mode,status,direction,flag in itertools.product((0,8,16,24),(0,1,2,3,4,5,255),(0,2,255),(0,4),(0,128)):
            compare(0xa0c2,fixture(mode,status,mode),regs(psw,0x81,direction,flag,1))
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'scope':'host logical differential; no physical descriptor engine or callback execution'},sort_keys=True,indent=2))
