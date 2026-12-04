#!/usr/bin/env python3
"""Offline original-reference normal data-route classification and preparation.
No device access; stop before transfer completion. All observations synthetic.
"""
import ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
class Data(C.Structure):
    _fields_=[('foreground',C.c_uint16)]+[(s,C.c_uint8) for s in ('status','error','logical','flag20','flag22','flag24','ie','e8')]
counts={};steps=reads=writes=turns=0
with tempfile.TemporaryDirectory() as td:
    lib=pathlib.Path(td)/'ref.so'
    subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(lib)],check=True)
    ref=C.CDLL(str(lib));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    adapter=pathlib.Path(td)/'adapter.c';adapter.write_text('#include <stdint.h>\ntypedef uint8_t(*R)(uint16_t);typedef void(*W)(uint16_t,uint8_t);static R r;static W w;void init(R a,W b){r=a;w=b;}uint8_t jm_xread(uint16_t a){return r(a);}void jm_xwrite(uint16_t a,uint8_t b){w(a,b);}\n')
    modelpath=pathlib.Path(td)/'model.so'
    subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-shared','-fPIC',str(pathlib.Path(__file__).with_name('jm_w2_data_prepare24.c')),str(adapter),'-o',str(modelpath)],check=True)
    model=C.CDLL(str(modelpath));RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8)
    model.init.argtypes=[RX,WX];model.init.restype=None;model.jm_data_prepare_turn.argtypes=[C.POINTER(Data)];model.jm_data_prepare_turn.restype=None
    for bank,psw,direction,status,flag,ready in itertools.product(range(2),(0,8,16,24),(0,1),range(256),(0,4),(0,1)):
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65];cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.code=cb;v.code_size=len(code)
        entry=0x7ff5 if direction else 0xcc0f
        for k,z in ((0x81,0x6f),(0xd0,psw),(0xa8,0x81),(0xe8,0x12),(0x86,0),(0x20,direction|flag),(0x22,0x20),(0x24,0xa5),(0x40,2),(0x41,status),(0x42,0),(0x5c,entry>>8),(0x5d,entry&255)):v.put(k,z)
        m={0x50e5:ready,0x006b:0x80 if ready else 0,0x35d1:0x12,0x35d2:0x34,0x0082:0xff,0x341c:1,0x341d:0x23,0x341e:0x11,0x341f:0x22,0x3420:0x33,0x3421:0x44,0x4c07:0x78,0x4c08:0x56,0x4c09:0x34,0x4c0a:0x12,0x4b0c:0xff};tr=[];missing=[]
        state=Data(entry,status,0,2,direction|flag,0x20,0xa5,0x81,0x12)
        mm=dict(m);tm=[]
        @RX
        def mr(a):
            if a not in mm:missing.append(('model',hex(a)));return 0
            z=mm[a];tm.append(('r',a,z));return z
        @WX
        def mw(a,z):mm[a]=z;tm.append(('w',a,z))
        model.init(mr,mw)
        @R
        def rd(_,a,p):
            if a not in m:missing.append((hex(v.pc),hex(a)));return 1
            p[0]=m[a];tr.append(('r',a,p[0]));return 0
        @W
        def wr(_,a,z):m[a]=z;tr.append(('w',a,z));return 0
        v.xread=rd;v.xwrite=wr
        def run(pc):
            global steps,reads,writes,turns
            assert v.get(0x5c)<<8|v.get(0x5d)==pc
            v.pc=pc;v.push_pc(0xffff);tr.clear();tm.clear()
            for i in range(5000):
                if v.pc==0xffff:break
                p=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(hex(p),rc,missing,tr[-5:]);steps+=1
            else:raise AssertionError(('limit',hex(v.pc)))
            assert v.get(0x81)==0x6f and v.get(0x86)==0
            model.jm_data_prepare_turn(C.byref(state))
            assert not missing and tr==tm and m==mm,(direction,status,flag,ready,hex(pc),next(((i,x,y) for i,(x,y) in enumerate(zip(tr,tm)) if x!=y),None),len(tr),len(tm),missing)
            assert (v.get(0x5c)<<8|v.get(0x5d),v.get(0x41),v.get(0x42),v.get(0x40),v.get(0x20),v.get(0x22),v.get(0x24),v.get(0xa8),v.get(0xe8))==(state.foreground,state.status,state.error,state.logical,state.flag20,state.flag22,state.flag24,state.ie,state.e8)
            reads+=sum(x[0]=='r' for x in tr);writes+=sum(x[0]=='w' for x in tr);turns+=1
        def ptr():return v.get(0x5c)<<8|v.get(0x5d)
        run(entry)
        if not ready:
            assert ptr()==entry and len(tr)==1 and tr[0][0]=='r' and v.get(0x41)==status
            key='wait'
        else:
            if not direction:
                assert ptr()==0x9530 and m[0x1480]==(6 if flag else 7) and m[0x1481]==0 and m[0x1482]==0x12 and m[0x1483]==0x34
                assert m[0x006b]==0 and v.get(0xa8)==0x81 and v.get(0xe8)==2
                run(0x9530);assert ptr()==0x9530 and tr==[('r',0x006b,0)]
                m[0x006b]=mm[0x006b]=0x80;run(0x9530)
            if status==4: target=0x9b39;key='buffer'
            elif status in (5,10):target=0xd228;key='length'
            elif status in (6,7,8,9):target=0xd228;key='count'
            elif status in (14,15):target=0x673b;key='long'
            else:target=0xa58d;key='reject'
            assert ptr()==target,(direction,status,flag,hex(ptr()),hex(target))
            if key=='reject':assert v.get(0x41)==3 and v.get(0x42)==1 and m[0x348a]==0x37
            else:
                if key in ('buffer','length'):
                    expected=bytes([0x23,1,0,0]) if flag else bytes([0x44,0x33,0,0])
                else:expected=bytes([0x78,0x56,0x34,0x12])
                addr=0x5040 if direction else 0x0100
                assert bytes(m[addr+i] for i in range(4))==expected
                assert bytes(m[0x349b-i] for i in range(4))==expected
                assert bool(v.get(0x22)&0x10)==(target==0xd228)
                if direction:
                    addr=0x5078 if flag else 0x5070
                    assert bytes(m[addr+i] for i in range(2))==bytes([0x34,0x12])
                    assert bool(v.get(0x24)&0x40)==(not flag)
        key=('path1_' if direction else 'path0_')+key;counts[key]=counts.get(key,0)+1
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'callback_turns':turns,'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'scope':'original vs semantic C normal data preparation, full status domain; exact ordered memory trace and state; explicit stable readiness, no completion or hardware'},sort_keys=True,indent=2))
