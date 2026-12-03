#!/usr/bin/env python3
"""Owner-local conditional AEA8 decode and discovery query-to-mode witness."""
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
    for bank,psw,value,mode in itertools.product(range(2),(0,8,16,24),range(256),(0x55,0x0e)):
        cb=(C.c_uint8*len(code)).from_buffer_copy(raw[0x10000+0x20000*bank:0x10000+0x20000*bank+len(code)])
        v=CPU();v.code=cb;v.code_size=len(code)
        for k,z in ((0x81,0x6f),(0xd0,psw),(0xa8,0x81),(0xe8,0x12),(0x47,mode),(0x6c,0x8e),(0x6d,0x9b)):v.put(k,z)
        m={0x349c:1,0x349d:0,0x349e:0,0x349f:0,0x3513:0x32,0x3416:0x80,0x3417:0x80,0x7098:0,0x34a0:0xa5,**dict.fromkeys(range(0x3424,0x343e),0),**dict.fromkeys(range(0x6300,0x6314),0),**dict.fromkeys(range(0x4c00,0x4c04),0x5a)};tr=[];tx=[]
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
            for i in range(5000):
                if v.pc==0xffff:break
                if v.pc==0xdcd9:
                    assert not v.get(0x98)&2;v.put(0x98,v.get(0x98)|2);events+=1
                pc=v.pc;assert ref.w2_step(C.byref(v))==0,hex(pc);steps+=1
                if pc==0xdce1:tx.append(v.get(0x99))
            else:raise AssertionError('limit')
            assert (v.get(0x6c)<<8|v.get(0x6d))==expected
            assert v.get(0x81)==0x6f and v.get(0xa8)==0x81 and v.get(0xe8)==0x12
            assert all(m[a]==0x5a for a in range(0x4c00,0x4c04))
            turns+=1;reads+=sum(t[0]=='r' for t in tr);writes+=sum(t[0]=='w' for t in tr)
        run(0x8e9b,0xd307);assert v.get(0x45)==2 and m[0x349e]==0x83
        run(0xd307,0xac68);assert [m[a] for a in (0x6302,0x6303,0x6307,0x630a,0x6312)]==[0xe4,0x83,0x0f,1,0x0f]
        m.update({0x7098:1,0x6300:value,0x630e:0x40});run(0xac68,0x9689);run(0x9689,0xd883);assert m[0x34f8]==value
        run(0xd883,0xaea8);assert v.get(0x45)==1
        run(0xaea8,0xd883);assert tr==[('r',0x34f8)]
        table={0:(0,0x30),1:(1,0x31),2:(2,0x32),14:(14,0x6d)}
        expected,byte=table.get(value,(mode,0x78));assert v.get(0x47)==expected and tx==[byte],(value,mode,v.get(0x47),tx)
        run(0xd883,0xd6cb);assert v.get(0x45)==0
        run(0xd6cb,0x8e9b);assert m[0x349c]==2
        run(0x8e9b,0xd307);assert m[0x349e]==2 and v.get(0x47)==expected
        key='recognized' if value in table else 'unrecognized';counts[key]=counts.get(key,0)+1
print(json.dumps({'classified_instructions':len(nodes),'classified_bytes':0xaeee-0xaea8,'cases':counts,'total_cases':sum(counts.values()),'callback_turns':turns,'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'synthetic_ti_events':events,'scope':'literal continuation-rooted owner-local decode, reencode and same-CPU conditional mode witness; no physical mapping'},sort_keys=True,indent=2))
