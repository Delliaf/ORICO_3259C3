#!/usr/bin/env python3
"""W2 connected status preparation, follow-up, idle and new normal admission.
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
class Ingress(C.Structure):
    _fields_=[('foreground',C.c_uint16),('response',C.c_uint16)]+[(s,C.c_uint8) for s in ('logical','mapped','status','error','flag20','flag21','flag22','flag23','flag24')]+[('table',C.c_uint8*8)]
counts={};steps=reads=writes=0;new_reads=new_writes=0
with tempfile.TemporaryDirectory() as td:
    td=pathlib.Path(td)
    flags=["gcc","-std=c11","-O0","-Wall","-Wextra","-Werror","-fPIC","-shared"]
    subprocess.run(flags+["-I"+str(root/"phase14"),"-I"+str(root/"phase15"),str(lift),"-o",str(td/"ref.so")],check=True)
    adapter=td/"adapter.c"
    adapter.write_text("#include <stdint.h>\ntypedef uint8_t(*R)(uint16_t);typedef void(*W)(uint16_t,uint8_t);static R r;static W w;void init(R a,W b){r=a;w=b;}uint8_t jm_xread(uint16_t a){return r(a);}void jm_xwrite(uint16_t a,uint8_t b){w(a,b);}\n")
    adapter.write_text(adapter.read_text()+"\nstatic R code;void code_init(R c){code=c;}uint8_t jm_cread(uint16_t a){return code(a);}\n")
    subprocess.run(flags+[str(pathlib.Path(__file__).with_name("jm_w2_queue_admission24.c")),str(pathlib.Path(__file__).with_name("jm_w2_ingress24.c")),str(pathlib.Path(__file__).with_name("jm_w2_status_wait24.c")),str(pathlib.Path(__file__).with_name("jm_w2_status24.c")),str(pathlib.Path(__file__).with_name("jm_w2_foreground24.c")),str(adapter),"-o",str(td/"model.so")],check=True)
    ref=C.CDLL(str(td/"ref.so"));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    model=C.CDLL(str(td/"model.so"));RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8)
    model.init.argtypes=[RX,WX];model.init.restype=None
    model.code_init.argtypes=[RX];model.code_init.restype=None
    model.jm_status_prepare.argtypes=[C.POINTER(Status)];model.jm_status_prepare.restype=C.c_uint8
    model.jm_status_followup.argtypes=[C.POINTER(Status)];model.jm_status_followup.restype=C.c_uint8
    model.jm_queue_admission.argtypes=[C.POINTER(Ingress),C.POINTER(C.c_uint8)];model.jm_queue_admission.restype=C.c_uint8
    model.jm_queue_deferred_gate.argtypes=[C.POINTER(Ingress)];model.jm_queue_deferred_gate.restype=C.c_uint8
    for bank,psw,direction,error,queued in itertools.product(range(2),(0,8,16,24),(0,1),(0,1),(0,1)):
        sense=4 if error else 0;flag2=4;acked=1;delay=0
        logical=0;flag25=0;phase=0;gate="ready"
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65];cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.pc=0xa58d;v.code=cb;v.code_size=len(code)
        st=Status(0xa58d,logical,error,direction|flag2,0x40|flag25)
        for k,z in ((0x81,0x6f),(0xd0,psw),(0xa8,0x81),(0xe8,0x12),(0x40,logical),(0x42,error),(0x41,4),(0x20,st.flag20),(0x24,st.flag24),(0x5c,0xa5),(0x5d,0x8d)):v.put(k,z)
        a={0x50e5:0 if gate=="wait_data" else 1,0x006b:0 if gate=="wait_data" else 0x80,0x50e6:0 if gate=="wait_status" else 8,0x007b:0 if gate=="wait_status" else 1,0x7026:int(gate=="busy_first"),0x6387:int(gate=="busy_second"),0x714c:int(gate=="busy_third"),0x0082:0xff,0x35d1:0x12,0x35d2:0x34,0x3488+logical:sense,0x4b0c:0xff,0x781b:0x20 if phase else 0x1b,0x780d:0x40,0x41e5:0 if phase else 3,0x780c:2 if phase else 0,**{0x4c0b+i:i+0x21 for i in range(8)}}
        b=dict(a);tr=[];tm=[];missing=[];qa=[];qb=[]
        @R
        def rd(_,addr,p):
            if addr==0x50e2 and qa:a[addr]=qa.pop(0)
            if addr not in a:missing.append((v.pc,addr));return 1
            p[0]=a[addr];tr.append(('r',addr,p[0]));return 0
        @W
        def wr(_,addr,value):a[addr]=value;tr.append(('w',addr,value));return 0
        @RX
        def mr(addr):
            if addr==0x50e2 and qb:b[addr]=qb.pop(0)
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
        # B974 waits before changing any state. Explicit ready observations in a second turn.
        for ready in (0,1):
            entry=0xb974
            assert st.foreground==entry and (v.get(0x5c)<<8|v.get(0x5d))==entry
            ready_addr=0x50e5 if direction else 0x006b
            patch={ready_addr:(1 if direction else 0x80) if ready else 0,
                   0x78e0:0 if acked else 0x80,0x50e2:0,0x502f:0x12,0x008b:0xa5}
            a.update(patch);b.update(patch)
            if ready and direction and not flag2:qa[:]=[1]*delay+[0];qb[:]=qa
            tr.clear();tm.clear();v.pc=entry;v.push_pc(0xffff)
            for _ in range(5000):
                if v.pc==0xffff:break
                pc=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(hex(pc),rc,missing,tr[-5:]);steps+=1
            else:raise AssertionError(('followup limit',hex(v.pc)))
            assert model.jm_status_followup(C.byref(st))==ready
            assert not missing and not qa and not qb and tr==tm and a==b,(direction,flag2,acked,delay,ready,tr,tm)
            assert (v.get(0x5c)<<8|v.get(0x5d),v.get(0x40),v.get(0x42),v.get(0x20),v.get(0x24))==(st.foreground,st.logical,st.error,st.flag20,st.flag24)
            assert v.get(0x81)==0x6f and v.get(0xa8)==0x81 and v.get(0xe8)==0x12
            if ready:
                assert st.foreground==0x551c and bool(st.flag24&1)==(not acked)
                if not flag2 and direction:assert a[0x502f]==(0x92 if delay else 0x12)
                if not flag2 and not direction:assert tr[-2:]==[('w',0x008b,0)]*2
            else:assert st.foreground==0xb974 and len(tr)==1
            counts['ready_followup' if ready else 'wait_followup']=counts.get('ready_followup' if ready else 'wait_followup',0)+1
            reads+=sum(x[0]=='r' for x in tr);writes+=sum(x[0]=='w' for x in tr)
        # Retain original CPU, memory and prior result. Only model representation changes.
        table=(C.c_uint8*8)(2,0,1,3,4,5,6,7)
        for i,z in enumerate(table):v.put(0x4a+i,z)
        new=Ingress(st.foreground,v.get(0x54)<<8|v.get(0x55),st.logical,v.get(0x43),v.get(0x41),st.error,st.flag20,v.get(0x21),v.get(0x22),v.get(0x23),st.flag24,table)
        slot_state=(C.c_uint8*2)(v.get(0x48),v.get(0x49));old_header=bytes(a[i] for i in range(0x4b10,0x4b20))
        def turn(entry,patch,expected,nextpc):
            global steps,new_reads,new_writes
            assert new.foreground==entry and (v.get(0x5c)<<8|v.get(0x5d))==entry
            a.update(patch);b.update(patch);tr.clear();tm.clear();v.pc=entry;v.push_pc(0xffff)
            for _ in range(5000):
                if v.pc==0xffff:break
                pc=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(hex(pc),rc,missing,tr[-5:]);steps+=1
            else:raise AssertionError(('queue limit',hex(v.pc)))
            result=model.jm_queue_admission(C.byref(new),slot_state) if entry==0x551c else model.jm_queue_deferred_gate(C.byref(new))
            assert result==expected and new.foreground==nextpc
            assert not missing and tr==tm and a==b,(entry,tr,tm)
            assert (v.get(0x5c)<<8|v.get(0x5d),v.get(0x54)<<8|v.get(0x55),v.get(0x40),v.get(0x43),v.get(0x41),v.get(0x42),v.get(0x20),v.get(0x21),v.get(0x22),v.get(0x23),v.get(0x24),v.get(0x48),v.get(0x49))==(new.foreground,new.response,new.logical,new.mapped,new.status,new.error,new.flag20,new.flag21,new.flag22,new.flag23,new.flag24,*slot_state)
            assert v.get(0x81)==0x6f and v.get(0xa8)==0x81 and v.get(0xe8)==0x12
            new_reads+=sum(x[0]=='r' for x in tr);new_writes+=sum(x[0]=='w' for x in tr)
        # B974 cleared the normal admission flag: no spontaneous new command.
        assert not new.flag24&8
        turn(0x551c,{0x78e5:0},0,0x551c)
        turn(0x551c,{0x78e5:1},2,0xc7b7)
        turn(0xc7b7,{0x78e5:0},0,0x551c)
        # Supply explicit next normal command observation; not an actual interrupt producer.
        new.flag24|=8;v.put(0x24,new.flag24)
        slot=31 if queued else 1;logical=2 if queued else 1
        patch={0x78e5:0,0x78e2:int(queued),0x3fad:31,0x3fcf:slot,0x78e0:1,0x780c:0x11|(0x20 if queued else 0),0x780d:logical<<5,0x41f2:0,0x7019:255,0x5056:0,0x5082:255,0x41f3+2*slot:slot,0x41f4+2*slot:255-slot}
        if queued:patch[0x3faf+31]=slot
        patch.update({0x3000+32*slot+i:(i+slot)&255 for i in range(32)})
        turn(0x551c,patch,1,0x7710)
        assert new.response==0x7b0d and new.logical==logical and new.mapped==table[logical]
        assert new.status==3 and new.error==0 and all(a[i]==0 for i in range(0x341c,0x3422))
        assert bytes(a[i] for i in range(0x4b10,0x4b20))==old_header
        assert a[0x3fad]==(0 if queued else 31)
        key='next_queued' if queued else 'next_direct';counts[key]=counts.get(key,0)+1
print(json.dumps({'cases':counts,'connected_sessions':counts['next_direct']+counts['next_queued'],'callback_turns':7*(counts['next_direct']+counts['next_queued']),'new_ordered_reads':new_reads,'new_ordered_writes':new_writes,'original_translation_steps_including_preparation':steps,'scope':'same CPU status preparation, withheld/ready followup, idle/defer/return and next normal admission; explicit events, no physical delivery or producer proof'},sort_keys=True,indent=2))
