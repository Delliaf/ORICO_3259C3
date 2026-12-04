#!/usr/bin/env python3
"""Bounded host comparison against pinned Phase15 machine translation."""
import ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
class State(C.Structure):
    _fields_=[('next',C.c_uint16),('depth',C.c_uint8),('scon',C.c_uint8),('sbuf',C.c_uint8),('flags',C.c_uint8)]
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
    subprocess.run(flags+[str(pathlib.Path(__file__).with_name('jm_w2_identify_continue23.c')),str(adapter),'-o',str(td/'model.so')],check=True)
    ref=C.CDLL(str(td/'ref.so'));model=C.CDLL(str(td/'model.so'));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8);model.init.argtypes=[RX,WX]
    for name in ('finish','pop'):
        f=getattr(model,'jm_identify_'+name);f.argtypes=[C.POINTER(State)];f.restype=C.c_uint8
    model.jm_identify_callback_route.argtypes=[C.c_uint8];model.jm_identify_callback_route.restype=C.c_uint16
    model.jm_identify_validate_prefix.restype=C.c_uint8
    def compare(name,entry,mem,bank,psw,depth=0,ti=0,state=0):
        global steps,reads,writes
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65];cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.pc=entry;v.code=cb;v.code_size=len(code);v.put(0x81,0x6f);v.put(0xd0,psw);v.put(0x45,depth);v.put(0x34,state);v.put(0x98,0xa0|ti);v.put(0x99,0x55);v.put(0x22,0xab);v.put(0x6c,entry>>8);v.put(0x6d,entry&255);v.push_pc(0xffff)
        a=dict(mem);b=dict(mem);tr=[];tm=[]
        @R
        def rd(_,addr,p):tr.append(('r',addr));p[0]=a.get(addr,0);return 0
        @W
        def wr(_,addr,value):tr.append(('w',addr,value));a[addr]=value;return 0
        @RX
        def mr(addr):tm.append(('r',addr));return b.get(addr,0)
        @WX
        def mw(addr,value):tm.append(('w',addr,value));b[addr]=value
        v.xread=rd;v.xwrite=wr;model.init(mr,mw)
        s=State(entry,depth,0xa0|ti,0x55,0xab)
        if name in ('finish','pop'):
            blocked=getattr(model,'jm_identify_'+name)(C.byref(s));stops={0xffff};expected=0xdcd9 if blocked else 0xffff
            if blocked:stops.add(0xdcd9)
        elif name=='callback_route':
            expected=model.jm_identify_callback_route(state);stops={0x5d2e,0x5d97,0x5d06,0x5d25}
        else:
            err=model.jm_identify_validate_prefix();expected=0xffff if err else 0x190b;stops={0xffff,0x190b}
        for i in range(3000):
            if v.pc in stops:break
            rc=ref.w2_step(C.byref(v));assert rc==0,(name,hex(v.pc),rc);steps+=1
        else:raise AssertionError(('limit',name,hex(v.pc)))
        assert v.pc==expected,(name,hex(v.pc),hex(expected),mem)
        assert tr==tm and a==b,(name,tr,tm)
        if name in ('finish','pop'):
            assert (v.get(0x6c)<<8|v.get(0x6d),v.get(0x45),v.get(0x98),v.get(0x99),v.get(0x22))==(s.next,s.depth,s.scon,s.sbuf,s.flags)
            if blocked:
                for _ in range(16):
                    assert ref.w2_step(C.byref(v))==0;steps+=1
                assert v.pc==0xdcd9 and tr==tm and v.get(0x98)==s.scon and v.get(0x99)==s.sbuf
            else:assert v.get(0x81)==0x6f
        if name=='validate_prefix' and err:assert v.get(0xd0)&0x80 and v.get(0x81)==0x6f
        key=name+('_uart_wait' if name in ('finish','pop') and blocked else '')
        counts[key]=counts.get(key,0)+1;reads+=sum(t[0]=='r' for t in tr);writes+=sum(t[0]=='w' for t in tr)
    for bank,psw in itertools.product(range(2),(0,8,16,24)):
        for gate,n,timer,ti,seed in itertools.product((0,1,0x80,0xff),(0,1,255),(0,1,255),(0,2),(0,0xff)):
            compare('finish',0xb907,{0x6387:gate,0x3464:n,0x7e19:timer,0x3414:seed},bank,psw,ti=ti)
        for depth,ti,seed in itertools.product((0,1,2,3,255),(0,2),(0,0x55,0xff)):
            compare('pop',0xd883,{0x3424+i:(seed+i)&255 for i in range(6)},bank,psw,depth=depth,ti=ti)
        for state,word,head,seed in itertools.product((0,1,2,255),(0,0x78,0x37c8,0x738c,0x8c73,0xc837,0xffff),(0,4,0x22,0xff),(0,0x55,0xff)):
            mem={0x3600:head,0x3604:word&255,0x3605:word>>8,0x3415:seed}
            compare('callback_route',0x5ccb,mem,bank,psw,state=state)
            if state==0:compare('validate_prefix',0x18cf,mem,bank,psw)
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'scope':'host logical differential only; UART wait bounded; no physical success'},sort_keys=True,indent=2))
