#!/usr/bin/env python3
"""Bounded original startup admission, timer retries and state/trace checks."""
import ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
counts={};steps=reads=writes=events=0
with tempfile.TemporaryDirectory() as td:
    lib=pathlib.Path(td)/'ref.so'
    subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(lib)],check=True)
    ref=C.CDLL(str(lib));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    for bank in range(2):
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65];cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        def run(mem,regs):
            global steps,reads,writes,events
            v=CPU();v.pc=0x7f5d;v.code=cb;v.code_size=len(code)
            for k,val in {0x81:0x6f,0x6c:0x7f,0x6d:0x5d,0xe8:0x12,0x8d:0x34,**regs}.items():v.put(k,val)
            v.push_pc(0xffff);m=dict(mem);tr=[];tx=[]
            @R
            def rd(_,a,p):
                tr.append(('r',a))
                if a not in m:return 1
                p[0]=m[a];return 0
            @W
            def wr(_,a,val):tr.append(('w',a,val));m[a]=val;return 0
            v.xread=rd;v.xwrite=wr
            for i in range(5000):
                if v.pc==0xffff:break
                if v.pc==0xdcd9:
                    assert not v.get(0x98)&2;v.put(0x98,v.get(0x98)|2);events+=1
                pc=v.pc;assert ref.w2_step(C.byref(v))==0,hex(pc);steps+=1
                if pc==0xdce1:tx.append(v.get(0x99))
            else:raise AssertionError('limit')
            assert v.get(0x81)==0x6f
            reads+=sum(t[0]=='r' for t in tr);writes+=sum(t[0]=='w' for t in tr)
            return v,m,tr,tx
        def ptr(v):return v.get(0x6c)<<8|v.get(0x6d)
        def count(s):counts[s]=counts.get(s,0)+1
        for psw,ie,ev,conf,ready,flag,config in itertools.product((0,8,16,24),(0,0x81),(1,255),(0,1,2,3,255),(0,0x10),(0,0x80),(0,1,255)):
            mem={0x35b2:ev,0x35b3:0xa5,0x7cff:conf,0x7cfd:0xff,0x7034:7,2:ready,0x346c:config,0x6348:0xff,0x7e26:0,**dict.fromkeys(range(0x4c00,0x4c04),0x5a)}
            v,m,tr,tx=run(mem,{0xd0:psw,0xa8:ie,0x20:0x81,0x22:flag})
            expected=[('r',0x35b2),('r',0x7cff)]+([('r',0x7cfd),('w',0x7cfd,0xe1)] if conf&3==2 else [])+[('w',0x35b2,0),('w',0x35b3,0),('w',0x7034,0),('r',2)]
            if ready and flag:byte=0x30;outie=ie&0x7f;target=0xc177;f=1
            else:
                expected += [('r',0x346c)];outie=ie
                if ready:byte=0x31 if not config else 0x34;target=0xc177;f=1
                elif not config:byte=0x35;target=0xd883;f=0x81
                else:byte=0x36;target=0xc177;f=1
            if target==0xc177:expected += [('w',0x7018,0xff),('w',0x701a,0x8a),('w',0x701b,0),('r',0x6348),('w',0x6348,0xfe)]
            assert tr==expected and tx==[byte,10,13],(tr,expected,tx)
            assert ptr(v)==target and v.get(0xa8)==outie and v.get(0x20)==f and v.get(0xe8)==0x12
            assert all(m[a]==0x5a for a in range(0x4c00,0x4c04));count(f'event_{byte:02x}')
        for psw,ie,timer,attempt in itertools.product((0,8,16,24),(0,0x81),(0,1,255),range(256)):
            mem={0x35b2:0,0x35b3:0xa5,0x7e26:timer,0x7034:attempt,0x7cd8:0x5a,**dict.fromkeys(range(0x4ff0,0x5000),0xa5),**dict.fromkeys(range(0x4c00,0x4c04),0x5a)}
            v,m,tr,tx=run(mem,{0xd0:psw,0xa8:ie,0x20:0x81})
            expected=[('r',0x35b2),('r',0x7e26)];outie=ie;e8=0x12
            if not timer:
                n=(attempt+1)&255;outie=ie&0x7f
                expected += [('r',0x7034),('w',0x7034,n),('r',0x7034)]
                if n==3:expected += [('w',0x7cd8,0xa5)]
                else:expected += [('w',0x7cfe,0xf8)];outie &=0xfe;e8=2
                expected += [('w',0x7071,0)]+[('w',a,0) for a in range(0x4ff0,0x5000)]+[('w',0x70f0,0x70)]
            assert tr==expected and not tx,(tr,expected)
            assert ptr(v)==0x7f5d and v.get(0xa8)==outie and v.get(0xe8)==e8 and v.get(0x8d)==(0xf2 if not timer else 0x34)
            assert all(m[a]==0x5a for a in range(0x4c00,0x4c04));count('timer_wait' if timer else 'timer_third' if attempt==2 else 'timer_other')
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'synthetic_ti_events':events,'scope':'bounded original 7F5D with explicit event and timer inputs; no physical producer or IRQ proof'},sort_keys=True,indent=2))
