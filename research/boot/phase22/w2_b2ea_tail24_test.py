#!/usr/bin/env python3
"""Original W2 B2EA direct D4B3 -> DC55 -> distinct 342C 12-byte stage -> D724.
Generated original reference, explicit synthetic latch/saved flags; no physical IRQ/USB.
"""
import ctypes as C,hashlib,itertools,json,pathlib,subprocess,sys,tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
class Gate(C.Structure):_fields_=[('control21',C.c_uint8),('ie',C.c_uint8),('e8',C.c_uint8),('saved_e8',C.c_uint8)]
counts={};steps=reads=writes=first_masked=first_restored=0
with tempfile.TemporaryDirectory() as td:
    td=pathlib.Path(td);opts=['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared']
    subprocess.run(opts+['-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(td/'ref.so')],check=True)
    adapter=td/'adapter.c';adapter.write_text('#include <stdint.h>\ntypedef uint8_t(*R)(uint16_t);typedef void(*W)(uint16_t,uint8_t);static R r;static W w;void init(R a,W b){r=a;w=b;}uint8_t jm_xread(uint16_t a){return r(a);}void jm_xwrite(uint16_t a,uint8_t b){w(a,b);}\n')
    src=pathlib.Path(__file__).parent
    subprocess.run(opts+[str(src/x) for x in ('jm_w2_b2ea_tail24.c','jm_w2_d4b3_gate24.c','jm_w2_irq_completion24.c')]+[str(adapter),'-o',str(td/'model.so')],check=True)
    ref=C.CDLL(str(td/'ref.so'));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    model=C.CDLL(str(td/'model.so'));RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8)
    model.init.argtypes=[RX,WX]
    model.jm_d4b3_gate_prefix.argtypes=[C.POINTER(Gate)];model.jm_d4b3_gate_prefix.restype=C.c_uint8
    model.jm_d4b3_dc55.argtypes=[C.POINTER(Gate)]
    model.jm_b2ea_stage.argtypes=[]
    model.jm_d4b3_d724.argtypes=[C.POINTER(Gate)]
    for bank,psw,ie,already,savedcase,seed,e8 in itertools.product(range(2),(0,8,16,24),(0,1,0x80,0x81),(0,1),(0,1,2),(0,0x5a),(0x12,0xff)):
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65]
        cb=(C.c_uint8*len(code)).from_buffer_copy(code);v=CPU();v.code=cb;v.code_size=len(code)
        prior_saved=(0,2,((4 if ie&1 else 0)|(2 if ie&0x80 else 0)))[savedcase]
        control=(0x20|8|prior_saved) if already else 0x20
        saved_e8=(0x55,0xa7,e8)[savedcase]
        for k,z in ((0x81,0x6f),(0xd0,psw),(0xa8,ie),(0xe8,e8),(0x21,control),(0x6f,saved_e8),(0x5c,0xb2),(0x5d,0xea)):
            v.put(k,z)
        m={0x342c+i:(seed+17*i+2)&255 for i in range(12)}
        m.update({0x7018:0xff});mm=dict(m);tr=[];tm=[];missing=[]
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
        v.pc=0xb2ea;v.push_pc(0xffff);start=v.get(0x81);visited=[];checkpoints={}
        for n in range(500):
            if v.pc==0xffff:break
            if v.pc in (0xd4b3,0xdc55,0xb2ed,0xb30e,0xd724):visited.append(v.pc)
            if v.pc in (0xb2ed,0xb30e,0xd724):checkpoints[v.pc]=(v.get(0x21),v.get(0xa8),v.get(0xe8),v.get(0x6f))
            pc=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(hex(pc),rc,missing[-4:],tr[-6:]);steps+=1
        else:raise AssertionError(('instruction_limit',hex(v.pc)))
        assert not missing and v.pc==0xffff
        assert all(x in visited for x in (0xd4b3,0xb2ed,0xb30e,0xd724)) and (0xdc55 in visited)==(not already)
        state=Gate(control,ie,e8,saved_e8)
        assert model.jm_d4b3_gate_prefix(C.byref(state))==already
        if not already:
            model.jm_d4b3_dc55(C.byref(state));first_masked+=1
            assert state.e8==2 and (state.ie&0x81)==0
        assert checkpoints[0xb2ed]==(state.control21,state.ie,state.e8,state.saved_e8)
        assert checkpoints[0xb30e]==checkpoints[0xd724]
        model.jm_b2ea_stage();model.jm_d4b3_d724(C.byref(state))
        assert tr==tm and m==mm and not missing,(bank,psw,ie,already,savedcase,seed,e8,tr,tm,missing)
        assert (v.get(0x21),v.get(0xa8),v.get(0xe8),v.get(0x6f))==(state.control21,state.ie,state.e8,state.saved_e8)
        assert v.get(0x81)==start-2 and (v.get(0xd0)&0x18)==psw
        assert len(tr)==29 and sum(x[0]=='r' for x in tr)==12 and sum(x[0]=='w' for x in tr)==17
        assert bytes(m[0x6300+i] for i in range(12))==bytes(m[0x342c+i] for i in range(12))
        assert tuple(m[0x6310+i] for i in range(4))==(8,0,0x0f,0x27) and m[0x7018]==0x21
        if not already:
            assert state.ie==ie and state.e8==e8;first_restored+=1
        counts['already_latched' if already else 'first_entry_restored']=counts.get('already_latched' if already else 'first_entry_restored',0)+1
        reads+=12;writes+=17
print(json.dumps({'cases':counts,'connected_cases':sum(counts.values()),'fresh_ie_e8_masked':first_masked,'fresh_ie_e8_restored':first_restored,'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'scope':'Same-CPU original B2EA D4B3/DC55 + 342C staging + D724 tail-jump, synthetic latch and source memory; not real IRQ/DMA'},sort_keys=True,indent=2))
