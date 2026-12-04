#!/usr/bin/env python3
"""Bounded original W2 context lifecycle contracts.
Owner-local inputs only; no physical access or target execution.
"""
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
        def run(entry,stop,mem,regs):
            global steps,reads,writes,events
            v=CPU();v.pc=entry;v.code=cb;v.code_size=len(code);v.put(0x81,0x6f)
            for k,val in regs.items():v.put(k,val)
            v.push_pc(0xffff);m=dict(mem);tr=[];tx=[]
            @R
            def rd(_,a,p):tr.append(('r',a));p[0]=m[a] if a in m else 0;return 0 if a in m else 1
            @W
            def wr(_,a,val):tr.append(('w',a,val));m[a]=val;return 0
            v.xread=rd;v.xwrite=wr
            for i in range(100000):
                if v.pc in (stop,0xffff):break
                if v.pc==0xdcd9:
                    assert not v.get(0x98)&2
                    v.put(0x98,v.get(0x98)|2);events+=1
                pc=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(hex(pc),rc);steps+=1
                if pc==0xdce1:tx.append(v.get(0x99))
            else:raise AssertionError(('limit',hex(v.pc)))
            assert v.pc==stop,(hex(v.pc),hex(stop))
            reads+=sum(t[0]=='r' for t in tr);writes+=sum(t[0]=='w' for t in tr)
            return v,m,tr,tx
        def count(name):counts[name]=counts.get(name,0)+1
        def ptr(v):return (v.get(0x6c)<<8)|v.get(0x6d)
        def base():return {**{a:0xa5 for a in range(0x3424,0x342a)},**{a:0xa5 for a in range(0x350d,0x3514)},0x3450:2,0x34a0:3,0x349c:2,0x7cdd:0xff,0x6922:0xff,**{a:0x5a for a in range(0x4c00,0x4c04)}}
        def checked(entry,mem,regs,expected,tx_expected,nextpc=None):
            v,m,tr,tx=run(entry,0xffff,mem,regs)
            assert tr==expected and tx==tx_expected,(hex(entry),tr,expected,tx)
            assert v.get(0x81)==0x6f
            if nextpc is not None:assert ptr(v)==nextpc,(hex(entry),hex(ptr(v)),hex(nextpc))
            assert all(m[a]==mem[a] for a in range(0x4c00,0x4c04))
            count(f'{entry:04X}');return v,m
        for psw,entry,flags in itertools.product((0,8,16,24),(0xad44,0xdb95,0xdba1),range(256)):
            mem=base();expected=[('w',a,0) for a in range(0x3424,0x342a)]+[('w',a,0) for a in (0x3513,0x3450,0x34a0)]+[('w',a,0) for i in range(3) for a in (0x3510+i,0x350d+i)]+[('w',0x7cdd,0)]
            v,m=checked(entry,mem,{0xd0:psw,0x2f:flags,0x22:0x54,0x34:3,0x45:3,0x6c:0xde,0x6d:0xad},expected,[],{0xad44:0xdead,0xdb95:0x8618,0xdba1:0xc177}[entry])
            assert v.get(0x34)==v.get(0x45)==0 and v.get(0x35)==3 and v.get(0x2f)==flags&0x60
            assert v.get(0x22)==(0x54 if entry==0xad44 else 0x55) and m[0x349c]==2
        for psw,owner,limit,status in itertools.product((0,8,16,24),range(256),(0,1,2,3,255),(0,0xff)):
            mem=base();mem.update({0x3513:owner,0x34a0:limit,0x6922:status});advance=owner<limit
            expected=[('r',0x34a0),('r',0x3513)]+([('r',0x3513),('w',0x3513,(owner+1)&255)] if advance else [])+[('r',0x6922),('w',0x6922,status|0x20 if advance else status&0xdf)]
            v,m=checked(0xba16,mem,{0xd0:psw,0x2f:0xff},expected,[0x37] if advance else [],0xc1a3 if advance else 0xbc88)
            assert v.get(0x2f)==(0xbf if advance else 0xff)
        for psw,mode,limit,total,reg in itertools.product((0,8,16,24),(0,1,2,3,255),(0,1,2,3,255),(0,1,2,3,255),(0,0x0e,0xff)):
            mem=base();mem.update({0x7cff:mode,0x34a0:limit,0x3450:total});change=(mode&3)==2 and limit==3 and total>=2
            expected=[('w',0x349c,0),('r',0x7cff)]+([('r',0x34a0)] if (mode&3)==2 else [])+([('r',0x3450)] if (mode&3)==2 and limit==3 else [])
            v,m=checked(0xbc88,mem,{0xd0:psw,0x47:reg},expected,[0x39,0x6d] if change else [0x39],0x4b5d)
            assert v.get(0x47)==(0x0e if change else reg)
        for psw,flags,owner,status in itertools.product((0,8,16,24),(0,255),(0,1,2,255),(0,0xff)):
            mem=base();mem.update({0x3513:owner,0x6922:status})
            v,m=checked(0xcbad,mem,{0xd0:psw,0x20:flags,0x22:flags,0x2f:flags,0x45:3,0x34:2},[('r',0x6922),('w',0x6922,status&0xdf)],[0x66,0x73],0xdf5d)
            assert v.get(0x20)==flags&0x7f and v.get(0x22)==flags&0xfe and v.get(0x2f)==flags&0xbf and v.get(0x34)==4 and v.get(0x45)==3 and m[0x3513]==owner
        for psw,owner,total,err,task in itertools.product((0,8,16,24),(0,1,2,3,255),(0,1,2,3,255),((0,0),(1,0),(0,1),(255,255)),(0,0x13,0x23,0x33,0xff)):
            mem=base();mem.update({0x3513:owner,0x3450:total,0x349d:err[0],0x349e:err[1],0x342c:task});expected=[('r',0x349d),('r',0x349e)]
            if any(err):nxt=0xd883;tx=[]
            elif task not in (0x13,0x23,0x33):expected += [('r',0x342c)];nxt=0xba16;tx=[0x78]
            else:
                expected += [('r',0x342c),('r',0x3513),('r',0x3450),('w',0x3510+total,(owner-1)&255),('r',0x3450),('w',0x3450,(total+1)&255)]
                expected += [('w',a,0) for a in range(0x3424,0x342a)]
                stack=[0]*6
                for target in (0xba16,0xdb61):
                    expected += [('r',0x3426),('r',0x3427),('w',0x3428,stack[2]),('w',0x3429,stack[3]),('r',0x3424),('r',0x3425),('w',0x3426,stack[0]),('w',0x3427,stack[1]),('w',0x3424,target>>8),('w',0x3425,target&255)]
                    stack=[target>>8,target&255]+stack[:4]
                nxt=0xc4ce;tx=[0x6f]
            v,m=checked(0x9ba3,mem,{0xd0:psw,0x45:3},expected,tx,nxt)
            if nxt==0xc4ce:assert v.get(0x45)==2 and [m[a] for a in range(0x3424,0x342a)]==stack
            else:assert v.get(0x45)==3
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'synthetic_ti_events':events,'scope':'bounded original reference; synthetic selector and status inputs; no physical port mapping or IRQ proof'},sort_keys=True,indent=2))
