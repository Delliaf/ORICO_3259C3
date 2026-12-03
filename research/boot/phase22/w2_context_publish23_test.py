#!/usr/bin/env python3
"""Bounded original W2 context publication differential.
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
    _fields_=[('next',C.c_uint16)]+[(k,C.c_uint8) for k in ('mode','index','state','flags','count')]+[('contexts',C.c_uint8*3)]
with tempfile.TemporaryDirectory() as td:
    lib=pathlib.Path(td)/'ref.so'
    subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(lib)],check=True)
    adapter=pathlib.Path(td)/'adapter.c'
    adapter.write_text('#include <stdint.h>\ntypedef uint8_t(*R)(uint16_t);typedef void(*W)(uint16_t,uint8_t);static R r;static W w;void init(R a,W b){r=a;w=b;}uint8_t jm_xread(uint16_t a){return r(a);}void jm_xwrite(uint16_t a,uint8_t b){w(a,b);}')
    subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared',str(pathlib.Path(__file__).with_name('jm_w2_context_publish23.c')),str(adapter),'-o',str(pathlib.Path(td)/'model.so')],check=True)
    model=C.CDLL(str(pathlib.Path(td)/'model.so'));RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8);model.init.argtypes=[RX,WX]
    for name,args in [('jm_capacity_engine',[C.POINTER(State),C.c_uint8]),('jm_capacity_refresh',[C.POINTER(State)]),('jm_capacity_mirror',[]),('jm_capacity_context',[C.c_uint8]),('jm_context_finalize',[C.POINTER(State)])]:
        f=getattr(model,name);f.argtypes=args;f.restype=None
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
        fields=(0x47,0x35,0x34,0x22,0x44)
        def compare(entry,mem,regs,i=0):
            a=dict(mem);tr=[]
            @RX
            def rd(addr):tr.append(('r',addr));return a.get(addr,0)
            @WX
            def wr(addr,val):tr.append(('w',addr,val));a[addr]=val
            model.init(rd,wr);s=State(0xdead,*[regs[k] for k in fields],(C.c_uint8*3)(*[regs[k] for k in (0x4a,0x4b,0x4c)]))
            if entry==0x98b4:model.jm_capacity_engine(C.byref(s),i)
            elif entry==0x7868:model.jm_capacity_refresh(C.byref(s))
            elif entry==0xaf77:model.jm_capacity_mirror()
            elif entry==0x666a:model.jm_capacity_context(i)
            else:model.jm_context_finalize(C.byref(s))
            regs={**regs,((regs[0xd0]>>3)&3)*8+7:i}
            v,m,reftr,tx=run(entry,0xffff,mem,regs)
            assert tr==reftr and a==m and not tx,(hex(entry),i,regs,tr[:60],reftr[:60])
            assert (v.get(0x6c)<<8|v.get(0x6d))==s.next
            assert [v.get(k) for k in fields]==[getattr(s,n) for n,_ in State._fields_[1:6]],(hex(entry),i,regs,[v.get(k) for k in fields],[getattr(s,n) for n,_ in State._fields_[1:6]])
            assert [v.get(k) for k in (0x4a,0x4b,0x4c)]==list(s.contexts)
            assert v.get(0x81)==0x6f and v.get(0xa8)==regs[0xa8]
            assert not any(0x4c00<=t[1]<=0x4c03 for t in tr), (hex(entry),i)
            count(f'{entry:04X}')
        def fixture(total,flag,status,seed):
            # Nonconstant synthetic patterns, no private payload.
            m={a:(a*17+seed)&255 for a in range(0x3e00,0x5000)}
            m.update({0x3450:total,0x3510:2,0x3511:0,0x3512:1,0x4c13:flag&1,0x4c14:(flag>>1)&1,0x70c0:status})
            return m
        def regs(psw,mode,index,ie):
            return {0xd0:psw,0x47:mode,0x35:index,0x34:2,0x22:0xff,0x44:0x55,0x4a:0xaa,0x4b:0xbb,0x4c:0xcc,0xa8:ie,0x6c:0xde,0x6d:0xad}
        for psw,mode,total,flag,status in itertools.product((0,8,16,24),(0,0x0e),(0,1,2,3,4),(0,1,2,3),(0,1,2)):
            compare(0x4c42,fixture(total,flag,status,0x5a),regs(psw,mode,0x55,0x81))
        for psw,mode,index,status in itertools.product((0,8,16,24),(0,0x0e),(0,1,2,42,43,127,255),(0,1,2)):
            compare(0x98b4,fixture(2,0,status,0xa5),regs(psw,mode,0x55,0),index)
        for psw,mode,index,flag,status in itertools.product((0,8,16,24),(0,0x0e),(0,3,255),(0,1),(0,1)):
            compare(0x7868,fixture(3,flag,status,0xa5),regs(psw,mode,index,0x81))
        for psw,i in itertools.product((0,8,16,24),range(256)):
            compare(0x666a,fixture(3,0,0,i),regs(psw,0x0e,0x55,0x81),i)
        for psw,seed in itertools.product((0,8,16,24),(0,255)):
            compare(0xaf77,fixture(3,0,0,seed),regs(psw,0x0e,0x55,0x81))
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'scope':'host logical differential; synthetic engine readback, no physical DMA or port mapping'},sort_keys=True,indent=2))
