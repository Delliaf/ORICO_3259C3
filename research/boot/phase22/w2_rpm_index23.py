#!/usr/bin/env python3
"""Bounded original W2 RPM index, reset and context-advance witnesses.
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
            def rd(_,a,p):tr.append(('r',a));p[0]=m.get(a,0);return 0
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
        # Reset clear range, not entire boot. Sentinels on both sides.
        mem={a:0xa5 for a in range(0x2fff,0x4ff1)}
        v,m,tr,tx=run(0xcf44,0xcf52,mem,{})
        assert tr==[('w',a,0) for a in range(0x3000,0x4ff0)]
        assert m[0x2fff]==m[0x4ff0]==0xa5 and not tx
        count('reset_clear')
        for psw,index in itertools.product((0,8,16,24),range(256)):
            # Original ADD A,A then ADD #0 discards the first carry.
            addr=0x4c00+((2*index)&255)
            flag=0x3fa9+index
            for trim in (0,1):
                mem={flag:trim,addr:0x15,addr+1:0x18,0x3a04:0xa5,0x3a05:0x5a}
                v,m,tr,tx=run(0x20a1,0x20fa,mem,{0xd0:psw,0x40:index})
                expected=[('r',flag),('w',0x3a05,1)] if trim else [('r',flag),('r',addr),('r',addr+1),('w',0x3a04,0x15),('w',0x3a05,0x18)]
                assert tr==expected and not tx,(index,trim,tr,expected)
                count('mode0e_rpm_index')
        # 4B5D first branch: context table access and increment, or exhausted prefix.
        for psw,total,idx in itertools.product((0,8,16,24),(0,1,2,3,255),(0,1,2,3,254,255)):
            table=0x3510+idx;mem={0x3450:total,0x349c:idx,table:0xa7,0x3513:0x5a,0x3487:0xff,0x3417:0x10}
            # Some synthetic large indices overlap other fields; use effective memory values.
            total=mem[0x3450];idx=mem[0x349c];table=0x3510+idx
            if idx<total:
                v,m,tr,tx=run(0x4b5d,0xffff,mem,{0xd0:psw,0x34:2})
                expected=[('r',0x3450),('r',0x349c),('r',0x349c),('r',table),('w',0x3513,mem.get(table,0)),('r',0x349c),('w',0x349c,(idx+1)&255)]
                assert tr==expected and tx==[0x69] and v.get(0x34)==1 and (v.get(0x6c)<<8|v.get(0x6d))==0xc452
                count('context_advance')
            else:
                v,m,tr,tx=run(0x4b5d,0x4baf,mem,{0xd0:psw,0x34:2})
                expected=[('r',0x3450),('r',0x349c),('r',0x3450),('w',0x3487,max(total-1,0))]
                if not total:expected += [('r',0x3417),('w',0x3417,mem[0x3417]|8)]
                assert tr==expected and not tx,(total,idx,tr,expected)
                count('context_exhausted_prefix')
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'synthetic_ti_events':events,'scope':'bounded original reference; no scheduler, hardware or nonzero RPM producer proof'},sort_keys=True,indent=2))
