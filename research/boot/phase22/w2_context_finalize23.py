#!/usr/bin/env python3
"""Bounded original W2 context-finalization and reporting contracts.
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
        def run(entry,stop,mem,regs,readback=None):
            global steps,reads,writes,events
            v=CPU();v.pc=entry;v.code=cb;v.code_size=len(code);v.put(0x81,0x6f)
            for k,val in regs.items():v.put(k,val)
            v.push_pc(0xffff);m=dict(mem);tr=[];tx=[]
            @R
            def rd(_,a,p):tr.append(('r',a));p[0]=readback if a==0x7cfc and readback is not None else m.get(a,0);return 0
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
        # 858E samples three bits independently after one register write.
        for psw,old,new in itertools.product((0,8,16,24),range(8),range(8)):
            v,m,tr,tx=run(0x858e,0xffff,{}, {0xd0:psw,0x2f:old|0xe0},new<<4)
            expected=[]
            for i in range(3):
                if (old^new)&(1<<i):expected.extend((0x61+i,0x7c if new&(1<<i) else 0x2d))
            assert tr==[('w',0x7cfc,1)]+[('r',0x7cfc)]*3 and tx==expected
            assert v.get(0x2f)==(0xc0|new|(0x20 if old!=new else 0)),(old,new,v.get(0x2f))
            count('status_transition')
        # 4BB2: publication loops, no downstream hardware or callback execution.
        for psw,last,total in itertools.product((0,8,16,24),(0,1,2,174,175,176,177,178,179,180,254),(0,1,3,255)):
            mem={0x3487:last,0x3450:total}
            mem.update({0x3510+i:(i*17+3)&255 for i in range(256)})
            mem.update({0x3fa6+i:(i*13+7)&255 for i in range(256)})
            v,m,tr,tx=run(0x4bb2,0x4c3f,mem,{0xd0:psw,0x2f:0x20})
            expected=[];model=dict(mem)
            def wr(a,val):expected.append(('w',a,val));model[a]=val
            def rd(a):expected.append(('r',a));return model.get(a,0)
            for a in range(0x3f9e,0x3fa1):wr(a,0)
            for a in range(0x4b50,0x4b5f):wr(a,0)
            for i in range(last+1):
                assert rd(0x3487)==last
                ctx=rd(0x3510+i);wr(0x7a06+8*i,ctx);wr(0x4b50+i,rd(0x3fa6+ctx))
            rd(0x3487)
            for i in range(total):
                assert rd(0x3450)==total;wr(0x350d+i,2)
            rd(0x3450)
            assert tr==expected and m==model and not tx,(last,total,tr[:25],expected[:25])
            assert v.get(0x35)==total and not v.get(0x2f)&0x20
            # Index 176..179 aliases RPM-reader addresses. Not a valid context proof.
            assert [a for k,a,*_ in tr if k=='w' and 0x4c00<=a<=0x4c03]==list(range(0x4c00,0x4c00+max(0,min(last-175,4))))
            count('publication_loops')
        # 8DA3 projects three state bytes and emits a UART status string.
        for psw,a,b,c,flag in itertools.product((0,8,16,24),(0,1,2,3,255),(0,1,2,3,255),(0,1,2,3,255),(0,1)):
            v,m,tr,tx=run(0x8da3,0xffff,{0x350d:a,0x350e:b,0x350f:c},{0xd0:psw,0x23:0x0c if flag else 8,0x3c:1,0x3d:2,0x3e:3,0x3f:4})
            expected=[('r',0x350e),('r',0x350f),('r',0x350d),('w',0x7cdd,a|((4*b)&255)|((c&15)<<4))]
            if 2 in (a,b,c):word=b'rdy'
            else:
                expected.append(('r',0x350d))
                if a!=1:expected.append(('r',0x350e))
                if a!=1 and b!=1:expected.append(('r',0x350f))
                word=b'sby' if 1 in (a,b,c) else b'stp'
            assert tr==expected and bytes(tx)==b'\n\r'+word+b'\n\r'
            clear=flag and word!=b'rdy'
            assert [v.get(x) for x in range(0x3c,0x40)]==([0]*4 if clear else [1,2,3,4])
            assert bool(v.get(0x23)&8)==(not clear)
            count('state_projection')
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'synthetic_ti_events':events,'scope':'bounded original reference; synthetic status and index fixtures, no hardware or real context reachability'},sort_keys=True,indent=2))
