#!/usr/bin/env python3
"""Original W2 673B two consecutive synthetic commands without CPU reset.
First 673B primary, then secondary, D4B3 latch naturally cleared by D724.
Explicit input event between commands; no physical timer/IRQ/DMA proof.
"""
import ctypes as C, hashlib,itertools,json,pathlib,subprocess,sys,tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
class Gate(C.Structure):_fields_=[('control21',C.c_uint8),('ie',C.c_uint8),('e8',C.c_uint8),('saved_e8',C.c_uint8)]
class Prefix(C.Structure):_fields_=[('next',C.c_uint16),('secondary',C.c_uint8)]
class Tail(C.Structure):_fields_=[('foreground',C.c_uint16),('mapped',C.c_uint8)]
cases=steps=reads=writes=first_entry=restored=0
with tempfile.TemporaryDirectory() as td:
    td=pathlib.Path(td);opts=['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared']
    subprocess.run(opts+['-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(td/'ref.so')],check=True)
    adapter=td/'adapter.c';adapter.write_text('#include <stdint.h>\ntypedef uint8_t(*R)(uint16_t);typedef void(*W)(uint16_t,uint8_t);static R r;static W w;void init(R a,W b){r=a;w=b;}uint8_t jm_xread(uint16_t a){return r(a);}void jm_xwrite(uint16_t a,uint8_t b){w(a,b);}\n')
    src=pathlib.Path(__file__).parent
    subprocess.run(opts+[str(src/x) for x in ('jm_w2_nested_descriptor24.c','jm_w2_irq_completion24.c','jm_w2_d4b3_gate24.c','jm_w2_short_control24.c','jm_w2_long_submit24.c')]+[str(adapter),'-o',str(td/'model.so')],check=True)
    ref=C.CDLL(str(td/'ref.so'));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    model=C.CDLL(str(td/'model.so'));RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8)
    model.init.argtypes=[RX,WX]
    model.jm_long_descriptor_prefix.argtypes=[C.POINTER(Prefix)]
    model.jm_short_submit_preset.argtypes=[C.c_uint8];model.jm_short_final_enable.argtypes=[C.c_uint8]
    model.jm_long_submit.argtypes=[C.c_uint8]
    model.jm_d4b3_gate_prefix.argtypes=[C.POINTER(Gate)];model.jm_d4b3_gate_prefix.restype=C.c_uint8
    model.jm_d4b3_dc55.argtypes=[C.POINTER(Gate)]
    model.jm_long_completion_tail.argtypes=[C.POINTER(Tail)]
    model.jm_d4b3_d724.argtypes=[C.POINTER(Gate)]
    for bank,psw,ie,port1,port2,seed in itertools.product(range(2),(0,8,16,24),(0,1,0x80,0x81),(0,1),(0,1),(0,0x5a)):
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65]
        cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.code=cb;v.code_size=len(code)
        for k,z in ((0x81,0x6f),(0xd0,psw),(0xa8,ie),(0xe8,0x12),(0x86,0),(0x20,0),(0x21,0x20),(0x6f,0x77),(0x43,1),(0x5c,0x67),(0x5d,0x3b)):
            v.put(k,z)
        m={0x7094:0xa5,0x7018:0xff};mm=dict(m);tr=[];tm=[];missing=[]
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
        for turn,port,secondary in ((0,port1,0),(1,port2,1)):
            # The next synthetic command supplies a fresh descriptor and port/mapped input;
            # CPU IRAM21 latch, saved IE/E8 and remaining XDATA are NOT reseeded.
            for i in range(4):m[0x4c07+i]=(seed+41*turn+37*i)&255;mm[0x4c07+i]=m[0x4c07+i]
            for i in range(12):m[0x343e+i]=(seed+17*i+2+turn)&255;mm[0x343e+i]=m[0x343e+i]
            mapped=2 if port else 1
            v.put(0x20,0x04*secondary|port);v.put(0x43,mapped)
            before=(v.get(0xa8),v.get(0xe8))
            assert not v.get(0x21)&8,('latch not clear before command',turn,v.get(0x21))
            assert v.get(0x81)==0x6f
            v.pc=0x673b;v.push_pc(0xffff)
            tr.clear();tm.clear();vis=[]
            for n in range(500):
                if v.pc==0xffff:break
                if v.pc in (0x6756,0x67d8,0xd4b3,0xdc55,0xd724):vis.append(v.pc)
                pc=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(hex(pc),rc,missing[-4:],tr[-6:]);steps+=1
            else:raise AssertionError(('instruction_limit',hex(v.pc)))
            assert not missing and v.pc==0xffff and (0xd4b3 in vis and 0xdc55 in vis and 0xd724 in vis)
            assert (0x6756 in vis)==(not secondary) and (0x67d8 in vis)==bool(secondary)
            p=Prefix(0,secondary);model.jm_long_descriptor_prefix(C.byref(p))
            assert p.next==(0x67b5 if secondary else 0x674b)
            if secondary:model.jm_long_submit(port)
            else:model.jm_short_submit_preset(port)
            gate=Gate(v.get(0x21)&0x20,before[0],before[1],v.get(0x6f))
            assert model.jm_d4b3_gate_prefix(C.byref(gate))==0
            model.jm_d4b3_dc55(C.byref(gate))
            first_entry+=1
            t=Tail(0,mapped);model.jm_long_completion_tail(C.byref(t));model.jm_d4b3_d724(C.byref(gate))
            if not secondary:model.jm_short_final_enable(port)
            assert not missing and tr==tm and m==mm,(turn,port,secondary,bank,psw,ie,tr[-8:],tm[-8:])
            assert v.get(0x21)==gate.control21 and not v.get(0x21)&8
            assert (v.get(0xa8),v.get(0xe8))==before==(gate.ie,gate.e8)
            assert v.get(0x6f)==gate.saved_e8 and (v.get(0x5c)<<8|v.get(0x5d))==t.foreground==0xabd3
            restored+=1
            reads+=sum(x[0]=='r' for x in tr);writes+=sum(x[0]=='w' for x in tr)
        cases+=1
print(json.dumps({'two_command_sessions':cases,'total_commands':2*cases,'natural_first_entry_latch_each_command':first_entry,'saved_ie_e8_restored_after_each_command':restored,'original_translation_steps':steps,'ordered_reads':reads,'ordered_writes':writes,'scope':'Same original CPU consecutive 673B short then long command with no reset of IRAM21/IE/E8, explicit fresh source descriptors; no actual asynchronous IRQ, transport or hardware owner'},sort_keys=True,indent=2))
