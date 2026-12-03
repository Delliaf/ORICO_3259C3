#!/usr/bin/env python3
"""Owner-local connected discovery query, registration and IDENTIFY admission witness."""
import ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
for p in ('phase14','phase13','phase2','phase15'):sys.path.insert(0,str(root/p))
from test_lift import CPU,R,W
from audit import dec
from assemble_w1 import Assembler
from lift_w1 import emit
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
code=raw[0x10000:0x10000+0xdf65];assert code==raw[0x30000:0x30000+0xdf65]
# Actual literal continuation producer, verified through connected execution below.
assert dec(code,0x8ecc)[1]=='MOV R6,#0xAE' and dec(code,0x8ece)[1]=='MOV R7,#0xA8'
asm=Assembler(root/'phase2/audit.py');p=0xaea8;nodes={};lines=[]
while p<0xaeee:
    n,ins,t=dec(code,p);b=code[p:p+n];assert asm.encode(p,ins)==b
    nodes[p]=(n,ins,t)
    line=emit(dict(offset=p,instruction_or_note=ins,target=t,bytes=b.hex())).replace('dp_get(s)','w2_dp_get(s)').replace('dp_put(s,','w2_dp_put(s,')
    if 'DPTR' in ins:
        prefix=f'case 0x{p:04x}: ';assert line.startswith(prefix);line=prefix+'if(direct_get(s,0x86)>1)return W2_DPTR_SELECTOR_UNKNOWN; '+line[len(prefix):]
    lines.append(line);p+=n
assert p==0xaeee
for p,(n,ins,t) in nodes.items():
    assert t is None or t in nodes or t==0xdcd9
    assert ins.split()[0] in ('RET','SJMP') or p+n in nodes
# Exact range was previously a gap. Do not silently overwrite an existing decoded instruction.
old=lift.read_text();assert all(f'case 0x{p:04x}:' not in old for p in nodes)
counts={};steps=reads=writes=turns=events=0
with tempfile.TemporaryDirectory() as td:
    td=pathlib.Path(td);extra=td/'extra.c';extra.write_text('#include "w2_cpu.h"\nextern int old_step(w1_cpu*);\nint w2_step(w1_cpu *s){uint8_t v=0,w=0;unsigned n=0;(void)v;(void)w;(void)n;switch(s->pc){\n'+'\n'.join(lines)+'\ndefault:return old_step(s);}}\n')
    (td/'old.c').write_text(old.replace('int w2_step(w1_cpu *s)','int old_step(w1_cpu *s)'))
    subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(extra),str(td/'old.c'),'-o',str(td/'ref.so')],check=True)
    ref=C.CDLL(str(td/'ref.so'));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    for bank,psw,value,limit,mask,conf in ((b,p,v,l,m,c) for b,p,v,l,c in itertools.product(range(2),(0,8,16,24),(0,1,2,14,255),range(1,4),(0,2)) for m in range(1<<l)):
        cb=(C.c_uint8*len(code)).from_buffer_copy(raw[0x10000+0x20000*bank:0x10000+0x20000*bank+len(code)])
        v=CPU();v.code=cb;v.code_size=len(code)
        for k,z in ((0x81,0x6f),(0xd0,psw),(0xa8,0x81),(0xe8,0x12),(0x47,0x55),(0x6c,0x8e),(0x6d,0x9b)):v.put(k,z)
        m={0x349c:1,0x349d:0,0x349e:0,0x349f:0,0x3513:0x32,0x3414:0,0x3416:0,0x3417:0,0x7098:0,0x34a0:0xa5,0x3450:0,0x6922:0xff,0x7cff:conf,**dict.fromkeys(range(0x3424,0x343e),0),**dict.fromkeys(range(0x6300,0x6314),0),**dict.fromkeys(range(0x4c00,0x4c04),0x5a)};tr=[];tx=[]
        @R
        def rd(_,a,p):
            tr.append(('r',a))
            if a not in m:return 1
            p[0]=m[a];return 0
        @W
        def wr(_,a,z):tr.append(('w',a,z));m[a]=z;return 0
        v.xread=rd;v.xwrite=wr
        def run(entry,expected):
            global steps,turns,reads,writes,events
            assert (v.get(0x6c)<<8|v.get(0x6d))==entry
            tr.clear();tx.clear();v.pc=entry;v.push_pc(0xffff)
            for i in range(10000):
                if v.pc==0xffff:break
                if v.pc==0xdcd9:
                    assert not v.get(0x98)&2;v.put(0x98,v.get(0x98)|2);events+=1
                pc=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(hex(pc),rc,tr[-5:]);steps+=1
                if pc==0xdce1:tx.append(v.get(0x99))
            else:raise AssertionError('limit')
            assert (v.get(0x6c)<<8|v.get(0x6d))==expected,(hex(entry),hex(expected),hex(v.get(0x6c)<<8|v.get(0x6d)))
            assert v.get(0x81)==0x6f and v.get(0xa8)==0x81 and v.get(0xe8)==0x12
            assert all(m[a]==0x5a for a in range(0x4c00,0x4c04))
            turns+=1;reads+=sum(t[0]=='r' for t in tr);writes+=sum(t[0]=='w' for t in tr)
        def complete(entry,nextpc,byte=0):
            m.update({0x7098:1,0x6300:byte,0x630e:0x40});run(entry,nextpc)
        def query(feature,byte,nextpc):
            run(0x8e9b,0xd307);assert m[0x349e]==feature
            run(0xd307,0xac68);assert [m[a] for a in (0x6302,0x6303,0x6307,0x6312)]==[0xe4,feature,15,15]
            complete(0xac68,0x9689,byte);run(0x9689,0xd883);run(0xd883,nextpc)
        def setup(feature,count,nextpc):
            run(0xd31d,0xb539);assert [m[a] for a in (0x6300,0x6302,0x6303,0x6312)]==[count,0xe8,feature,15]
            complete(0xb539,0xd883);run(0xd883,nextpc)
        query(0x83,value,0xaea8);run(0xaea8,0xd883);run(0xd883,0xd6cb);run(0xd6cb,0x8e9b)
        mode=value if value in (0,1,2,14) else 0x55;assert v.get(0x47)==mode
        query(2,limit,0xd6cb);assert m[0x34a0]==limit;run(0xd6cb,0x8e9b)
        run(0x8e9b,0xd31d);assert m[0x3513]==0;setup(0x21,0,0xba16)
        expected_contexts=[]
        for i in range(limit):
            run(0xba16,0xc1a3);assert m[0x3513]==i+1
            run(0xc1a3,0xd31d);setup(2,1,0xc2fe);run(0xc2fe,0xd31d);setup(2,0,0xdb54)
            run(0xdb54,0xa3e2);m[0x7e11]=0;run(0xa3e2,0xd307);run(0xd307,0xac68)
            assert m[0x6307]==i and m[0x6312]==15
            present=bool(mask&(1<<i));complete(0xac68,0x9ba3,0x13 if present else 0x12)
            run(0x9ba3,0xc4ce if present else 0xba16)
            if present:
                expected_contexts.append(i);assert m[0x3450]==len(expected_contexts) and m[0x3510+len(expected_contexts)-1]==i
                run(0xc4ce,0xd31d);setup(1,255,0xdb61);run(0xdb61,0xc1cf);m[0x7098]=1;run(0xc1cf,0xd883);run(0xd883,0xba16)
        run(0xba16,0xbc88);run(0xbc88,0x4b5d)
        assert m[0x3450]==len(expected_contexts) and m[0x349c]==0
        assert [m[0x3510+i] for i in range(len(expected_contexts))]==expected_contexts
        assert v.get(0x47)==(14 if conf==2 and limit==3 and len(expected_contexts)>=2 else mode)
        if expected_contexts:
            run(0x4b5d,0xc452);assert m[0x3513]==expected_contexts[0] and m[0x349c]==1 and v.get(0x34)==1
            run(0xc452,0xa11d);run(0xa11d,0xb70e)
            assert [m[a] for a in (0x6300,0x6302,0x6312)]==[1,0xec,expected_contexts[0]]
            key='identify_descriptor'
        else:key='empty_discovery_boundary'
        counts[key]=counts.get(key,0)+1
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'callback_turns':turns,'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'synthetic_ti_events':events,'scope':'connected original queries and discovery to first IDENTIFY descriptor; synthetic status and signatures, no physical mapping'},sort_keys=True,indent=2))
