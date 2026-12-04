#!/usr/bin/env python3
"""W01 Phase24W: remaining four D4B3 direct callsites, original W2 lift vs independently authored bounded C.
Local verified private Flash only; ordered XDATA and interrupt state; not physical USB/IRQ/DMA proof.
"""
import argparse
import ctypes as C
import hashlib
import itertools
import json
import pathlib
import subprocess
import sys
import tempfile

p=argparse.ArgumentParser()
p.add_argument('phase16');p.add_argument('flash')
p.add_argument('--wrong-owner',action='store_true')
p.add_argument('--wrong-order',action='store_true')
args=p.parse_args();root=pathlib.Path(args.phase16);raw=pathlib.Path(args.flash).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'

class Gate(C.Structure):
    _fields_=[('control21',C.c_uint8),('ie',C.c_uint8),('e8',C.c_uint8),('saved_e8',C.c_uint8)]

cases={'C27D':0,'CC8E':0,'D211':0,'D5ED':0}
steps=reads=writes=fresh=latched=0
checkpoints={'C280':0,'CC91':0,'D214':0,'D5F0':0}
with tempfile.TemporaryDirectory() as td:
    td=pathlib.Path(td)
    opts=['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared']
    subprocess.run(opts+['-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(td/'ref.so')],check=True)
    adapter=td/'adapter.c'
    adapter.write_text('#include <stdint.h>\ntypedef uint8_t(*R)(uint16_t);typedef void(*W)(uint16_t,uint8_t);static R r;static W w;void init(R a,W b){r=a;w=b;}uint8_t jm_xread(uint16_t a){return r(a);}void jm_xwrite(uint16_t a,uint8_t b){w(a,b);}\n')
    src=pathlib.Path(__file__).parent
    sem=(src/'jm_w2_four_callers24.c').read_text()
    if args.wrong_owner:sem=sem.replace('W(0x6312u,owner);','W(0x6312u,(uint8_t)(owner^1u));')
    if args.wrong_order:sem=sem.replace('owner=R(0x6312u);W(0x343cu,owner);','owner=R(0x6312u);W(0x343cu,(uint8_t)(owner^1u));')
    assert sem != (src/'jm_w2_four_callers24.c').read_text() if (args.wrong_owner or args.wrong_order) else True
    stage=td/'jm_w2_four_callers24.c';stage.write_text(sem)
    subprocess.run(opts+[str(stage),str(src/'jm_w2_d4b3_gate24.c'),str(src/'jm_w2_irq_completion24.c'),str(adapter),'-o',str(td/'model.so')],check=True)
    ref=C.CDLL(str(td/'ref.so'));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    model=C.CDLL(str(td/'model.so'));RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8)
    model.init.argtypes=[RX,WX]
    model.jm_d4b3_gate_prefix.argtypes=[C.POINTER(Gate)];model.jm_d4b3_gate_prefix.restype=C.c_uint8
    model.jm_d4b3_dc55.argtypes=[C.POINTER(Gate)];model.jm_d4b3_d724.argtypes=[C.POINTER(Gate)]
    callbacks={0xc27d:model.jm_c27d_stage,0xcc8e:model.jm_cc8e_stage,0xd211:model.jm_d211_stage,0xd5ed:model.jm_d5ed_stage}
    for callback in callbacks.values():callback.argtypes=[];callback.restype=None
    after={0xc27d:0xc280,0xcc8e:0xcc91,0xd211:0xd214,0xd5ed:0xd5f0}
    before_restore={0xc27d:0xc2a5,0xcc8e:0xcca9,0xd211:0xd225,0xd5ed:0xd5fd}
    for bank,psw,ie,already,savedcase,seed,e8,entry in itertools.product(range(2),(0,8,16,24),(0,1,0x80,0x81),(0,1),(0,1,2),(0,0x5a),(0x12,0xff),callbacks):
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65]
        cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.code=cb;v.code_size=len(code)
        saved=(0,2,((4 if ie&1 else 0)|(2 if ie&0x80 else 0)))[savedcase]
        control=(0x20|8|saved) if already else 0x20
        saved_e8=(0x55,0xa7,e8)[savedcase]
        for addr,val in ((0x81,0x6f),(0xd0,psw),(0xa8,ie),(0xe8,e8),(0x21,control),(0x6f,saved_e8)):
            v.put(addr,val)
        m={0x342c+i:(seed+11*i+5)&255 for i in range(16)}
        m.update({0x3513:(seed+0x13)&255,0x7018:0xee})
        m.update({0x6300+i:(seed+7*i+3)&255 for i in range(20)})
        mm=dict(m);tr=[];tm=[];missing=[]
        @R
        def rd(_,a,p):
            if a not in m:missing.append(('original',hex(v.pc),hex(a)));return 1
            p[0]=m[a];tr.append(('r',a,p[0]));return 0
        @W
        def wr(_,a,z):m[a]=z;tr.append(('w',a,z));return 0
        @RX
        def mr(a):
            if a not in mm:missing.append(('model',hex(a)));return 0
            z=mm[a];tm.append(('r',a,z));return z
        @WX
        def mw(a,z):mm[a]=z;tm.append(('w',a,z))
        v.xread=rd;v.xwrite=wr;model.init(mr,mw)
        v.pc=entry;v.push_pc(0xffff);start=v.get(0x81)
        visited=[];boundary={}
        for _ in range(1400):
            if v.pc==0xffff:break
            if v.pc in (0xd4b3,0xdc55,after[entry],before_restore[entry],0xd724):
                visited.append(v.pc)
                boundary[v.pc]=(v.get(0x21),v.get(0xa8),v.get(0xe8),v.get(0x6f))
            pc=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(hex(pc),rc,missing[-4:],tr[-6:]);steps+=1
        else:raise AssertionError(('instruction_limit',hex(v.pc),hex(entry)))
        assert not missing and v.pc==0xffff
        assert all(x in visited for x in (0xd4b3,after[entry],before_restore[entry],0xd724))
        assert (0xdc55 in visited)==(not already)
        state=Gate(control,ie,e8,saved_e8)
        assert model.jm_d4b3_gate_prefix(C.byref(state))==already
        if not already:
            model.jm_d4b3_dc55(C.byref(state));fresh+=1
            assert state.e8==2 and (state.ie&0x81)==0
        else:latched+=1
        assert boundary[after[entry]]==(state.control21,state.ie,state.e8,state.saved_e8)
        callbacks[entry]()
        assert boundary[before_restore[entry]]==(state.control21,state.ie,state.e8,state.saved_e8)
        model.jm_d4b3_d724(C.byref(state))
        assert tr==tm and m==mm,(hex(entry),bank,psw,ie,already,savedcase,seed,e8,'diff:',next(((i,x,y) for i,(x,y) in enumerate(itertools.zip_longest(tr,tm)) if x!=y),None),len(tr),len(tm))
        assert (v.get(0x21),v.get(0xa8),v.get(0xe8),v.get(0x6f))==(state.control21,state.ie,state.e8,state.saved_e8)
        assert v.get(0x81)==start-2 and (v.get(0xd0)&0x18)==psw
        assert m[0x7018]==0x21
        if entry==0xc27d:
            assert bytes(m[0x6300+i] for i in range(12))==bytes(m[0x342c+i] for i in range(12))
            assert tuple(m[0x6310+i] for i in range(4))==(8,0,m[0x3513],0x27)
        elif entry==0xcc8e:
            assert all(m[0x6300+i]==0 for i in range(16))
            assert bytes(m[0x342c+i] for i in range(16))==bytes((seed+7*i+3)&255 for i in range(16))
            assert m[0x343c]==(seed+7*18+3)&255 and all(m[0x6310+i]==0 for i in range(3))
        elif entry==0xd211:
            assert tuple(m[0x6310+i] for i in range(4))==(0,4,0x0f,0x27)
        else:
            assert tuple(m[0x6310+i] for i in range(4))==(0,0,0x0f,0x27)
        if not already:assert state.ie==ie and state.e8==e8
        cases[f'{entry:04X}']+=1
        checkpoints[f'{after[entry]:04X}']+=1
        reads+=sum(x[0]=='r' for x in tr);writes+=sum(x[0]=='w' for x in tr)
print(json.dumps({'cases':cases,'total_cases':sum(cases.values()),'fresh_ie_e8_restored':fresh,'already_latched_fixture':latched,'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'checked_after_gate':checkpoints,'scope':'Same-CPU original C27D/CC8E/D211/D5ED D4B3/DC55 and D724 tail, exact XDATA and selected IRAM/SFR, synthetic entry/latch; not physical IRQ/USB/DMA'},sort_keys=True,indent=2))
