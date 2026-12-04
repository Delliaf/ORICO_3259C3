#!/usr/bin/env python3
"""W01 Phase24X: original CC8E/C27D reverse AB00 direction, two calls, no state/XDATA reseed.
Two artificial entry events only; full original lift vs independent semantic model, no physical DMA/IRQ.
"""
import ctypes as C,hashlib,itertools,json,pathlib,subprocess,sys,tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
class Gate(C.Structure):_fields_=[('control21',C.c_uint8),('ie',C.c_uint8),('e8',C.c_uint8),('saved_e8',C.c_uint8)]
counts={'C27D_to_CC8E':0,'CC8E_to_C27D':0};steps=reads=writes=0
with tempfile.TemporaryDirectory() as td:
    td=pathlib.Path(td);opts=['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared']
    subprocess.run(opts+['-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(td/'ref.so')],check=True)
    adapter=td/'adapter.c';adapter.write_text('#include <stdint.h>\ntypedef uint8_t(*R)(uint16_t);typedef void(*W)(uint16_t,uint8_t);static R r;static W w;void init(R a,W b){r=a;w=b;}uint8_t jm_xread(uint16_t a){return r(a);}void jm_xwrite(uint16_t a,uint8_t b){w(a,b);}\n')
    src=pathlib.Path(__file__).parent
    subprocess.run(opts+[str(src/n) for n in ('jm_w2_four_callers24.c','jm_w2_d4b3_gate24.c','jm_w2_irq_completion24.c')]+[str(adapter),'-o',str(td/'model.so')],check=True)
    ref=C.CDLL(str(td/'ref.so'));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    model=C.CDLL(str(td/'model.so'));RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8)
    model.init.argtypes=[RX,WX]
    model.jm_d4b3_gate_prefix.argtypes=[C.POINTER(Gate)];model.jm_d4b3_gate_prefix.restype=C.c_uint8
    model.jm_d4b3_dc55.argtypes=[C.POINTER(Gate)];model.jm_d4b3_d724.argtypes=[C.POINTER(Gate)]
    model.jm_c27d_stage.argtypes=[];model.jm_cc8e_stage.argtypes=[]
    for bank,psw,ie,seed,e8,pair in itertools.product(range(2),(0,8,16,24),(0,1,0x80,0x81),(0,0x5a,0xff),(0x12,0xff),((0xc27d,0xcc8e),(0xcc8e,0xc27d))):
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65]
        cb=(C.c_uint8*len(code)).from_buffer_copy(code);v=CPU();v.code=cb;v.code_size=len(code)
        for k,z in ((0x81,0x6f),(0xd0,psw),(0xa8,ie),(0xe8,e8),(0x21,0x20),(0x6f,0xa7)):v.put(k,z)
        m={0x342c+i:(seed+11*i+5)&255 for i in range(16)}
        m.update({0x3513:(seed+0x13)&255,0x7018:0xee})
        m.update({0x6300+i:(seed+7*i+3)&255 for i in range(20)})
        mm=dict(m);old342c=bytes(m[0x342c+i] for i in range(16));old6300=bytes(m[0x6300+i] for i in range(20));tr=[];tm=[];missing=[]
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
        state=Gate(0x20,ie,e8,0xa7)
        for turn,entry in enumerate(pair):
            assert v.get(0x21)&8==0 and state.control21&8==0
            v.pc=entry;v.push_pc(0xffff);start=v.get(0x81);tr.clear();tm.clear();vis=[]
            for i in range(1300):
                if v.pc==0xffff:break
                if v.pc in (0xd4b3,0xdc55,0xd724):vis.append(v.pc)
                pc=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(hex(pc),rc,missing[-4:],tr[-6:]);steps+=1
            else:raise AssertionError(('limit',hex(v.pc)))
            assert not missing and v.pc==0xffff and all(z in vis for z in (0xd4b3,0xdc55,0xd724))
            assert model.jm_d4b3_gate_prefix(C.byref(state))==0
            model.jm_d4b3_dc55(C.byref(state))
            (model.jm_c27d_stage if entry==0xc27d else model.jm_cc8e_stage)()
            model.jm_d4b3_d724(C.byref(state))
            assert tr==tm and m==mm,(pair,turn,bank,psw,ie,seed,e8,next(((i,x,y) for i,(x,y) in enumerate(itertools.zip_longest(tr,tm)) if x!=y),None))
            assert (v.get(0x21),v.get(0xa8),v.get(0xe8),v.get(0x6f))==(state.control21,state.ie,state.e8,state.saved_e8)
            assert state.ie==ie and state.e8==e8 and (state.control21&8)==0 and v.get(0x81)==start-2
            reads+=sum(z[0]=='r' for z in tr);writes+=sum(z[0]=='w' for z in tr)
        if pair==(0xc27d,0xcc8e):
            assert bytes(m[0x342c+i] for i in range(12))==old342c[:12]
            assert bytes(m[0x342c+i] for i in range(12,16))==old6300[12:16]
            assert m[0x343c]==(seed+0x13)&255
            assert all(m[0x6300+i]==0 for i in range(16))
            counts['C27D_to_CC8E']+=1
        else:
            assert bytes(m[0x342c+i] for i in range(16))==old6300[:16]
            assert bytes(m[0x6300+i] for i in range(12))==old6300[:12]
            assert all(m[0x6300+i]==0 for i in range(12,16))
            assert m[0x6312]==(seed+0x13)&255
            counts['CC8E_to_C27D']+=1
print(json.dumps({'cases':counts,'connected_sessions':sum(counts.values()),'commands':2*sum(counts.values()),'original_translation_steps':steps,'ordered_reads':reads,'ordered_writes':writes,'scope':'Same-CPU C27D/CC8E two direction sequences, only explicit synthetic entry+call sentinel between calls, IE/E8 and XDATA retained, not real hardware event'},sort_keys=True,indent=2))
