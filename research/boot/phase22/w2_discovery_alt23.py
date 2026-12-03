#!/usr/bin/env python3
"""Bounded original W2 alternate discovery paths.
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
        def run(entry,stop,mem,regs,readback=()):
            global steps,reads,writes,events
            v=CPU();v.pc=entry;v.code=cb;v.code_size=len(code);v.put(0x81,0x6f)
            for k,val in regs.items():v.put(k,val)
            v.push_pc(0xffff);m=dict(mem);tr=[];tx=[];seq=iter(readback)
            @R
            def rd(_,a,p):
                tr.append(('r',a))
                if a not in m:return 1
                p[0]=next(seq,m[a]) if a==0x7cfc else m[a];return 0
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
        for psw,hi,lo in itertools.product((0,8,16,24),(0,1,255),range(256)):
            mem=base();mem.update({0x349d:hi,0x349e:lo,0x3417:0x81,**{a:a&255 for a in range(0x342c,0x3437)}})
            expected=[('r',0x349d),('r',0x349e)]
            if hi==0 and lo==2:
                expected += [('r',0x342c),('w',0x34a0,mem[0x342c])]
            elif hi==0 and lo in (0x83,0x84):
                for i,a in enumerate((0x342c,0x342d,0x3430,0x3431,0x3432,0x3434,0x3435,0x3436)):
                    expected += [('r',a),('w',0x34f8+i,mem[a])]
            else:expected += [('r',0x3417),('w',0x3417,0xa1)]
            checked(0x9689,mem,{0xd0:psw},expected,[],0xd883)
        for psw,wait,flag,mode,owner in itertools.product((0,8,16,24),(0,1,255),(0,0x40),(0,0x10,0x11),(0,1,255)):
            mem=base();mem.update({0x7e11:wait,0x3513:owner,0x3514:mode,0x349f:0x55,0x349d:1,0x349e:2,**dict.fromkeys(range(0x342c,0x343e),0xa5)})
            expected=[('r',0x7e11)];tx=[];nxt=0xa3e2
            if wait==0 and not flag:
                expected += [('r',0x3513),('w',0x349f,(owner-1)&255),('w',0x349d,0),('w',0x349e,0)]+[('w',a,0) for a in range(0x342c,0x343e)];tx=[0x38];nxt=0xd307
            elif wait==0:
                expected += [('w',a,0) for a in range(0x3424,0x342a)]+[('r',0x3514)];stack=[0]*6
                for target in (0xaa9e if mode==0x10 else 0xd19b,0xdb61):
                    expected += [('r',0x3426),('r',0x3427),('w',0x3428,stack[2]),('w',0x3429,stack[3]),('r',0x3424),('r',0x3425),('w',0x3426,stack[0]),('w',0x3427,stack[1]),('w',0x3424,target>>8),('w',0x3425,target&255)]
                    stack=[target>>8,target&255]+stack[:4]
                tx=[0x38,0x2b];nxt=0xc4ce
            v,m=checked(0xa3e2,mem,{0xd0:psw,0x2f:flag,0x45:3,0x6c:0xa3,0x6d:0xe2},expected,tx,nxt)
            assert v.get(0x45)==(2 if wait==0 and flag else 3)
        for psw,mode,owner,bound in itertools.product((0,8,16,24),(0,0x10,0x11,255),(0,1,2,255),(0,1,2,255)):
            mem=base();mem.update({0x3514:mode,0x3513:owner,0x632f:0xa5,0x3417:0x80})
            expected=[('r',0x3514)];tx=[]
            if mode==0x10:expected += [('r',0x3513)]
            if mode==0 or (mode==0x10 and owner<bound):
                expected += [('r',0x3513),('w',0x3513,(owner+1)&255),('r',0x6922),('w',0x6922,0xff),('r',0x632f),('w',0x632f,0xa5),('r',0x632f),('w',0x632f,0xa4)];tx=[0x37];nxt=0xc1a3
            elif mode==0x10:nxt=0xd19b
            else:expected += [('r',0x3417),('w',0x3417,0x82)];nxt=0xcbad
            checked(0xaa9e,mem,{0xd0:psw,0x44:bound},expected,tx,nxt)
        for psw,mode,owner,idx,bound in itertools.product((0,8,16,24),(0,0x10,0x11),(0,1,255),(0,1,2,3),(0,1,2,3)):
            mem=base();mem.update({0x3514:mode,0x3513:owner,0x349c:idx,0x3417:0x80})
            expected=[('r',0x3514)];tx=[];state=2
            if mode==0x10:expected += [('r',0x349c)]
            if mode==0:
                expected += [('r',0x3513),('w',0x3513,(owner-1)&255)];tx=[0x69];nxt=0xc452;state=1
            elif mode==0x10 and idx<bound:
                expected += [('r',0x349c),('w',0x3513,2-idx),('r',0x349c),('w',0x349c,idx+1)];tx=[0x69];nxt=0xc452;state=1
            elif mode==0x10:nxt=0xd333
            else:expected += [('r',0x3417),('w',0x3417,0x82)];nxt=0xcbad
            v,m=checked(0xa332,mem,{0xd0:psw,0x34:2,0x44:bound,0x4a:2,0x4b:1,0x4c:0},expected,tx,nxt)
            assert v.get(0x34)==state
        for psw,admit,sequence in itertools.product((0,8,16,24),(0,2,255),((0x10,),(0,0x20),(0,0,0x10),(0,0,0,0x20))):
            mem=base();mem.update({0x7095:admit,0x7cfc:0,0x7018:0,0x7e2d:0})
            v,m,tr,tx=run(0xc177,0xffff,mem,{0xd0:psw,0x2f:0,0x34:3,0x6c:0xc1,0x6d:0x77},sequence)
            expected=[('r',0x7095)]
            if admit&2:
                expected += [('w',0x7018,0xff)]+[('r',0x7cfc)]*len(sequence)+[('w',0x7e2d,30)]
                assert ptr(v)==0xb6d4 and v.get(0x34)==0 and v.get(0x2f)&8 and tx==[0x73]
            else:assert ptr(v)==0xc177 and v.get(0x34)==3 and v.get(0x2f)==0 and not tx
            assert tr==expected,(sequence,tr,expected);count('C177')
        for psw,ready,admit,timer in itertools.product((0,8,16,24),(0,1,0x20,255),(0,2,255),(0,1,255)):
            mem=base();mem.update({0x7098:ready,0x7095:admit,0x7e2d:timer,0x3416:0x81,**{a:a&255 for a in range(0x6300,0x6314)}})
            v,m,tr,tx=run(0xb6d4,0xffff,mem,{0xd0:psw,0xa8:0x81,0xe8:0x12,0x2f:8,0x6c:0xb6,0x6d:0xd4})
            if ready&1:
                assert ptr(v)==0xdb2d and m[0x7e11]==10 and v.get(0x2f)&8
                assert all(m[0x342c+i]==mem[0x6300+i] for i in range(16)) and m[0x343c]==mem[0x6312]
                assert all(m[a]==0 for a in range(0x6300,0x6313)) and m[0x7018]==0x21
                assert m[0x3416]==0x81 and ('r',0x7095) not in tr
            else:
                assert ptr(v)==(0xc177 if not admit&2 else 0xcbad if timer==0 else 0xb6d4)
                assert m[0x3416]==(0xc1 if timer==0 else 0x81) and bool(v.get(0x2f)&8)==bool(admit&2)
                assert tr==[('r',0x7098),('r',0x7e2d)]+([('r',0x3416),('w',0x3416,0xc1)] if timer==0 else [])+[('r',0x7095)]
            assert not tx and v.get(0xa8)==0x81 and v.get(0xe8)==0x12;count('B6D4')
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'synthetic_ti_events':events,'scope':'bounded original alternate discovery reference; explicit observations; no physical mapping or IRQ proof'},sort_keys=True,indent=2))
