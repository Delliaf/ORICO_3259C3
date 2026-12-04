#!/usr/bin/env python3
"""Bounded normal W2 queue selection; original lift vs semantic C, offline only."""
import ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
class Ingress(C.Structure):
    _fields_=[('foreground',C.c_uint16),('response',C.c_uint16)]+[(s,C.c_uint8) for s in ('logical','mapped','status','error','flag20','flag21','flag22','flag23','flag24')]+[('table',C.c_uint8*8)]
counts={};steps=reads=writes=0
with tempfile.TemporaryDirectory() as td:
    td=pathlib.Path(td);flags=['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared']
    subprocess.run(flags+['-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(td/'ref.so')],check=True)
    adapter=td/'adapter.c';adapter.write_text('#include <stdint.h>\ntypedef uint8_t(*R)(uint16_t);typedef void(*W)(uint16_t,uint8_t);static R r;static W w;void init(R a,W b){r=a;w=b;}uint8_t jm_xread(uint16_t a){return r(a);}void jm_xwrite(uint16_t a,uint8_t b){w(a,b);}\n')
    subprocess.run(flags+[str(pathlib.Path(__file__).with_name(n)) for n in ('jm_w2_queue_admission24.c','jm_w2_ingress24.c')]+[str(adapter),'-o',str(td/'model.so')],check=True)
    ref=C.CDLL(str(td/'ref.so'));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    model=C.CDLL(str(td/'model.so'));RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8)
    model.init.argtypes=[RX,WX];model.init.restype=None
    model.jm_queue_admission.argtypes=[C.POINTER(Ingress),C.POINTER(C.c_uint8)];model.jm_queue_admission.restype=C.c_uint8
    model.jm_queue_deferred_gate.argtypes=[C.POINTER(Ingress)];model.jm_queue_deferred_gate.restype=C.c_uint8
    def compare(bank,psw,ie,entry,mem,flag24,kind,expected,logical=0):
        global steps,reads,writes
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65];cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.pc=entry;v.code=cb;v.code_size=len(code)
        st=Ingress(entry,0xdf5e,1,2,4,1,0x04,0x90,0xa0,0x83,flag24,(C.c_uint8*8)(2,0,1,3,4,5,6,7));slots=(C.c_uint8*2)(0xa5,0x5a)
        regs={0x81:0x6f,0xd0:psw,0xa8:ie,0xe8:0x12,0x5c:entry>>8,0x5d:entry&255,0x54:st.response>>8,0x55:st.response&255,0x40:st.logical,0x43:st.mapped,0x41:st.status,0x42:st.error,0x20:st.flag20,0x21:st.flag21,0x22:st.flag22,0x23:st.flag23,0x24:st.flag24,0x48:slots[0],0x49:slots[1]}
        regs.update({0x4a+i:z for i,z in enumerate(st.table)})
        for k,z in regs.items():v.put(k,z)
        a=dict(mem);b=dict(mem);tr=[];tm=[];missing=[]
        @R
        def rd(_,addr,p):
            if addr not in a:missing.append((hex(v.pc),hex(addr)));return 1
            p[0]=a[addr];tr.append(('r',addr,p[0]));return 0
        @W
        def wr(_,addr,value):a[addr]=value;tr.append(('w',addr,value));return 0
        @RX
        def mr(addr):
            if addr not in b:missing.append(('model',hex(addr)));return 0
            value=b[addr];tm.append(('r',addr,value));return value
        @WX
        def mw(addr,value):b[addr]=value;tm.append(('w',addr,value))
        v.xread=rd;v.xwrite=wr;model.init(mr,mw);v.push_pc(0xffff)
        for _ in range(5000):
            if v.pc==0xffff:break
            pc=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(hex(pc),rc,missing,tr[-5:]);steps+=1
        else:raise AssertionError(('limit',hex(v.pc)))
        actual=model.jm_queue_admission(C.byref(st),slots) if entry==0x551c else model.jm_queue_deferred_gate(C.byref(st))
        assert actual==expected
        assert not missing and tr==tm and a==b,(kind, next(((i,x,y) for i,(x,y) in enumerate(zip(tr,tm)) if x!=y),None),len(tr),len(tm),missing)
        assert (v.get(0x5c)<<8|v.get(0x5d),v.get(0x54)<<8|v.get(0x55),v.get(0x40),v.get(0x43),v.get(0x41),v.get(0x42),v.get(0x20),v.get(0x21),v.get(0x22),v.get(0x23),v.get(0x24),v.get(0x48),v.get(0x49))==(st.foreground,st.response,st.logical,st.mapped,st.status,st.error,st.flag20,st.flag21,st.flag22,st.flag23,st.flag24,*slots),kind
        assert v.get(0x81)==0x6f and v.get(0xa8)==ie and v.get(0xe8)==0x12
        if expected==1:
            assert st.foreground==0x7710 and st.response==0x7b0d and st.logical==logical and st.mapped==(2,0,1)[logical]
        counts[kind]=counts.get(kind,0)+1;reads+=sum(x[0]=='r' for x in tr);writes+=sum(x[0]=='w' for x in tr)
    for bank,psw in itertools.product(range(2),(0,8,16,24)):
        compare(bank,psw,0x81,0x551c,{0x78e5:1},0,'defer',2)
        compare(bank,psw,0x81,0x551c,{0x78e5:0},0,'idle',0)
        compare(bank,psw,0x81,0xc7b7,{0x78e5:0},0,'return_to_poll',0)
        compare(bank,psw,0x81,0xc7b7,{0x78e5:1,0x78e4:0,0x78e3:0},0,'deferred_wait',0)
        compare(bank,psw,0x81,0xc7b7,{0x78e5:1,0x78e4:1,0x4b04:0},0,'deferred_route',2)
        for slot,logical,queued,tail,ie in itertools.product((0,1,7,31),(0,1,2),(False,True),(0,31),(0,0x81)):
            if not queued and tail:continue
            m={0x78e5:0,0x78e2:1 if queued else 0,0x3fad:tail,0x3fcf:slot,0x78e0:1,0x780c:0x11|(0x20 if queued else 0),0x780d:logical<<5,0x41f2:0,0x7019:255,0x5056:0,0x5082:255,0x41f3+2*slot:slot,0x41f4+2*slot:255-slot}
            if queued:m[0x3faf+tail]=slot
            m.update({0x3000+32*slot+i:(i+slot)&255 for i in range(32)})
            compare(bank,psw,ie,0x551c,m,8,'queued' if queued else 'direct',1,logical)
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'scope':'bounded valid 551C normal admission and C7B7 idle/deferred gates; no device access or physical ownership proof'},sort_keys=True,indent=2))
