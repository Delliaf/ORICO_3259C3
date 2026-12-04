#!/usr/bin/env python3
"""Original W2 D4C7 and DCC3(zero R7) caller: exact isolated XDATA trace.
Static-only callsite index is a search lead, not dynamic coverage or hardware ACK.
"""
import ctypes as C, hashlib, itertools, json, pathlib, re, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
asm=(root/'phase15/out/w2_LOCAL.asm').read_text()
assert 'D4B3: JB 0x0B,0xD4C6' in asm and 'D4C7: MOV DPTR,#0x632C' in asm
calls=sorted((int(x,16),op) for x,op in re.findall(r'(?m)^([0-9A-F]{4}): (LCALL|LJMP) 0xD4C7$',asm))
assert calls==[(0xb4b7,'LCALL'),(0xbafd,'LCALL'),(0xcb56,'LCALL'),(0xdccb,'LJMP'),(0xdde9,'LCALL')],calls
setters=re.findall(r'(?m)^([0-9A-F]{4}): SETB 0x0B$',asm)
clearers=re.findall(r'(?m)^([0-9A-F]{4}): CLR 0x0B$',asm)
assert setters==['D4B6'] and clearers==['D732'],(setters,clearers)
counts={};steps=reads=writes=0
with tempfile.TemporaryDirectory() as td:
    td=pathlib.Path(td);opts=['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared']
    subprocess.run(opts+['-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(td/'ref.so')],check=True)
    adapter=td/'adapter.c';adapter.write_text('#include <stdint.h>\ntypedef void(*W)(uint16_t,uint8_t);static W w;void init(W f){w=f;}void jm_xwrite(uint16_t a,uint8_t b){w(a,b);}\n')
    subprocess.run(opts+[str(pathlib.Path(__file__).with_name('jm_w2_d4c7_effect24.c')),str(adapter),'-o',str(td/'model.so')],check=True)
    ref=C.CDLL(str(td/'ref.so'));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    model=C.CDLL(str(td/'model.so'));WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8)
    model.init.argtypes=[WX];model.init.restype=None;model.jm_d4c7_effect.restype=None
    for bank,psw,ie,entry,seed in itertools.product(range(2),(0,8,16,24),(0,1,0x80,0x81),(0xd4c7,0xdcc3),(0,0x5a,0xff)):
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65];cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.pc=entry;v.code=cb;v.code_size=len(code)
        for k,z in ((0x81,0x6f),(0xd0,psw),(0xa8,ie),(0xe8,0x12),(0x86,0),(7+(psw>>3)*8,0)):
            v.put(k,z)
        a={0x632c:seed,0x632f:0x5a^seed};b=dict(a);tr=[];tm=[]
        @R
        def rd(_,addr,p):raise AssertionError(('unexpected MOVX read',hex(addr),hex(v.pc)))
        @W
        def wr(_,addr,value):a[addr]=value;tr.append(('w',addr,value));return 0
        @WX
        def mw(addr,value):b[addr]=value;tm.append(('w',addr,value))
        v.xread=rd;v.xwrite=wr;model.init(mw)
        v.push_pc(0xffff);start=v.get(0x81)
        for n in range(50):
            if v.pc==0xffff:break
            pc=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(hex(pc),rc);steps+=1
        else:raise AssertionError(('not returned',hex(v.pc)))
        model.jm_d4c7_effect()
        assert tr==tm==[('w',0x632c,0x0c),('w',0x632f,0),('w',0x632c,0),('w',0x632f,0)],tr
        assert a==b=={0x632c:0,0x632f:0}
        assert v.get(0x81)==start-2 and v.get(0xa8)==ie and v.get(0xe8)==0x12
        assert v.get(0xd0)&0x18==psw
        counts['dcc3_zero_branch' if entry==0xdcc3 else 'd4c7_direct']=counts.get('dcc3_zero_branch' if entry==0xdcc3 else 'd4c7_direct',0)+1
        writes+=len(tr)
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'original_translation_steps':steps,'reads':reads,'writes':writes,'static_direct_or_tail_jump_callers':[f'{a:04X}:{op}' for a,op in calls],'static_explicit_latch_setter':setters,'static_explicit_latch_clearer':clearers,'scope':'Same-CPU original standalone D4C7 and DCC3 R7=0 tail jump; static ordinary text callsites only, no dynamic completeness or physical acknowledgment'},indent=2,sort_keys=True))
