#!/usr/bin/env python3
"""Local differential; TI events are explicit synthetic fixtures, not hardware."""
import ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
class State(C.Structure):_fields_=[('next',C.c_uint16),('depth',C.c_uint8)]
counts={};steps=reads=writes=events=0
with tempfile.TemporaryDirectory() as td:
    td=pathlib.Path(td);adapter=td/'adapter.c'
    adapter.write_text('''#include <stdint.h>
typedef uint8_t (*rfn)(uint16_t);typedef void (*wfn)(uint16_t,uint8_t);typedef void (*tfn)(uint8_t);
static rfn rd;static wfn wr;static tfn tx;
void init(rfn r,wfn w,tfn t){rd=r;wr=w;tx=t;}
uint8_t jm_xread(uint16_t a){return rd(a);}void jm_xwrite(uint16_t a,uint8_t b){wr(a,b);}void jm_tx(uint8_t b){tx(b);}
''')
    flags=['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared']
    subprocess.run(flags+['-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(td/'ref.so')],check=True)
    subprocess.run(flags+[str(pathlib.Path(__file__).with_name('jm_w2_identify_dispatch23.c')),str(adapter),'-o',str(td/'model.so')],check=True)
    ref=C.CDLL(str(td/'ref.so'));model=C.CDLL(str(td/'model.so'));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8);TX=C.CFUNCTYPE(None,C.c_uint8);model.init.argtypes=[RX,WX,TX];model.jm_dispatch_body.argtypes=[C.POINTER(State),C.c_uint16,C.c_uint8];model.jm_dispatch_body.restype=None
    def compare(bank,psw,entry,depth,bit,mem):
        global steps,reads,writes,events
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65];cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.pc=entry;v.code=cb;v.code_size=len(code);v.put(0x81,0x6f);v.put(0xd0,psw);v.put(0x45,depth);v.put(0x2f,bit<<6);v.put(0x98,0xa0);v.push_pc(0xffff)
        a=dict(mem);b=dict(mem);tr=[];tm=[]
        @R
        def rd(_,addr,p):tr.append(('r',addr));p[0]=a.get(addr,0);return 0
        @W
        def wr(_,addr,value):tr.append(('w',addr,value));a[addr]=value;return 0
        @RX
        def mr(addr):tm.append(('r',addr));return b.get(addr,0)
        @WX
        def mw(addr,value):tm.append(('w',addr,value));b[addr]=value
        @TX
        def tx(value):tm.append(('tx',value))
        v.xread=rd;v.xwrite=wr;model.init(mr,mw,tx);s=State(0,depth);model.jm_dispatch_body(C.byref(s),entry,bit)
        for i in range(3000):
            if v.pc==0xffff:break
            if v.pc==0xdcd9:
                assert not v.get(0x98)&2
                for _ in range(4):assert ref.w2_step(C.byref(v))==0;steps+=1
                assert v.pc==0xdcd9
                v.put(0x98,v.get(0x98)|2);events+=1
            pc=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(hex(pc),rc);steps+=1
            if pc==0xdce1:tr.append(('tx',v.get(0x99)))
        else:raise AssertionError(('limit',hex(v.pc)))
        assert tr==tm and a==b,(hex(entry),tr,tm)
        assert (v.get(0x6c)<<8|v.get(0x6d),v.get(0x45),v.get(0x81))==(s.next,s.depth,0x6f)
        key=f'{entry:04X}';counts[key]=counts.get(key,0)+1;reads+=sum(t[0]=='r' for t in tr);writes+=sum(t[0]=='w' for t in tr)
    for bank,psw,depth in itertools.product(range(2),(0,8,16,24),(0,1,3,255)):
        mem={0x3424+i:0x80+i for i in range(6)}
        for entry in (0x5d06,0x5d97,0x5d25,0x5d33):compare(bank,psw,entry,depth,0,{**mem,0x3414:depth})
        for bit,active,mode,owner in itertools.product((0,1),(0,1,255),(0,6,255),(0,0x10,0xff)):
            compare(bank,psw,0x5d3a,depth,bit,{**mem,0x345d:active,0x345e:mode,0x3514:owner})
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'synthetic_ti_events':events,'scope':'host logical suffix; explicit TI injection; no hardware or target execution'},sort_keys=True,indent=2))
