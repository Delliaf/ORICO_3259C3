#!/usr/bin/env python3
"""Bounded original W2 taskfile setup differential, no device access."""
import ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
counts={};steps=reads=writes=0
with tempfile.TemporaryDirectory() as td:
    td=pathlib.Path(td);adapter=td/'adapter.c'
    adapter.write_text('''#include <stdint.h>
typedef uint8_t (*rfn)(uint16_t);typedef void (*wfn)(uint16_t,uint8_t);
static rfn rd;static wfn wr;
void init(rfn r,wfn w){rd=r;wr=w;}
uint8_t jm_xread(uint16_t a){return rd(a);}void jm_xwrite(uint16_t a,uint8_t b){wr(a,b);}
''')
    flags=['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared']
    subprocess.run(flags+['-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(td/'ref.so')],check=True)
    subprocess.run(flags+[str(pathlib.Path(__file__).with_name('jm_w2_identify_setup23.c')),str(adapter),'-o',str(td/'model.so')],check=True)
    ref=C.CDLL(str(td/'ref.so'));model=C.CDLL(str(td/'model.so'));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8);model.init.argtypes=[RX,WX]
    model.jm_setup.argtypes=[C.c_uint16,C.POINTER(C.c_uint8)]
    for f in (model.jm_setup,model.jm_setup_submit,model.jm_setup_poll):f.restype=C.c_uint16
    def compare(bank,psw,entry,mem,state,ea):
        global steps,reads,writes
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65];cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.pc=entry;v.code=cb;v.code_size=len(code);v.put(0x81,0x6f);v.put(0xd0,psw);v.put(0xa8,ea);v.put(0x34,state);v.put(0x6c,entry>>8);v.put(0x6d,entry&255);v.push_pc(0xffff)
        a=dict(mem);b=dict(mem);tr=[];tm=[]
        @R
        def rd(_,addr,p):tr.append(('r',addr));p[0]=a.get(addr,0);return 0
        @W
        def wr(_,addr,value):tr.append(('w',addr,value));a[addr]=value;return 0
        @RX
        def mr(addr):tm.append(('r',addr));return b.get(addr,0)
        @WX
        def mw(addr,value):tm.append(('w',addr,value));b[addr]=value
        v.xread=rd;v.xwrite=wr;model.init(mr,mw);s=C.c_uint8(state)
        if entry==0xdd9a:expected=model.jm_setup_submit()
        elif entry==0xb8d0:expected=model.jm_setup_poll()
        else:expected=model.jm_setup(entry,C.byref(s))
        for i in range(3000):
            if v.pc==0xffff:break
            rc=ref.w2_step(C.byref(v));assert rc==0,(hex(v.pc),rc);steps+=1
        else:raise AssertionError(('limit',hex(v.pc)))
        assert tr==tm and a==b,(hex(entry),tr,tm)
        assert (v.get(0x6c)<<8|v.get(0x6d),v.get(0x34),v.get(0x81),v.get(0xa8))==(expected,s.value,0x6f,ea)
        key=f'{entry:04X}';counts[key]=counts.get(key,0)+1;reads+=sum(t[0]=='r' for t in tr);writes+=sum(t[0]=='w' for t in tr)
    for bank,psw,ea,seed in itertools.product(range(2),(0,8,16,24),(0,0x81),(0,1,255)):
        mem={0x342c+i:(seed+i)&255 for i in range(18)}
        for entry in (0xce0f,0xd0a7,0xd042,0xc922,0xc8fe):
            for mode in (0,6,0xff):compare(bank,psw,entry,{**mem,0x345e:mode},seed,ea)
        for ctx in (0,1,2,255):compare(bank,psw,0xdd9a,{**mem,0x3513:ctx},seed,ea)
        for ready,timer,status,owner in itertools.product((0,1,0x20,0xff),(0,1),(0,0x40,0x41,0xff),(0,1,255)):
            compare(bank,psw,0xb8d0,{**{0x6300+i:(seed+i)&255 for i in range(19)},0x630e:status,0x6312:owner,0x7098:ready,0x7e2d:timer,0x3414:seed},seed,ea)
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'scope':'host XDATA differential, no physical ATA or target ABI'},sort_keys=True,indent=2))
