#!/usr/bin/env python3
"""Owner-local connected discovery query, startup admission, discovery, alternate IDENTIFY routes and publication witness."""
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
counts={};steps=reads=writes=turns=events=0;identifies=setup_commands=pages=mismatches=capacity_disagreements=rc16_pages=0
with tempfile.TemporaryDirectory() as td:
    td=pathlib.Path(td);extra=td/'extra.c';extra.write_text('#include "w2_cpu.h"\nextern int old_step(w1_cpu*);\nint w2_step(w1_cpu *s){uint8_t v=0,w=0;unsigned n=0;(void)v;(void)w;(void)n;switch(s->pc){\n'+'\n'.join(lines)+'\ndefault:return old_step(s);}}\n')
    (td/'old.c').write_text(old.replace('int w2_step(w1_cpu *s)','int old_step(w1_cpu *s)'))
    subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(extra),str(td/'old.c'),'-o',str(td/'ref.so')],check=True)
    ref=C.CDLL(str(td/'ref.so'));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    for bank,psw,(limit,mask),route,transfer in itertools.product(range(2),(0,8,16,24),((1,1),(2,2),(3,5)),(0x738c,0x8c73),(0,1)):
        value=14;conf=0
        cb=(C.c_uint8*len(code)).from_buffer_copy(raw[0x10000+0x20000*bank:0x10000+0x20000*bank+len(code)])
        v=CPU();v.code=cb;v.code_size=len(code)
        for k,z in ((0x81,0x6f),(0xd0,psw),(0xa8,0x81),(0xe8,0x12),(0x47,0x55),(0x6c,0x8e),(0x6d,0x9b)):v.put(k,z)
        m={0x349c:1,0x349d:0,0x349e:0,0x349f:0,0x3513:0x32,0x3414:0,0x3416:0,0x3417:0,0x7098:0,0x34a0:0xa5,0x3450:0,0x6922:0xff,0x7cff:conf,**dict.fromkeys(range(0x3424,0x343e),0),**dict.fromkeys(range(0x6300,0x6314),0),**dict.fromkeys(range(0x4c00,0x4c04),0)};tr=[];tx=[]
        @R
        def rd(_,a,p):
            tr.append(('r',a))
            if a not in m:return 1
            p[0]=m[a];return 0
        @W
        def wr(_,a,z):tr.append(('w',a,z));m[a]=z;return 0
        v.xread=rd;v.xwrite=wr
        def run(entry,expected,scheduled=True):
            global steps,turns,reads,writes,events
            if scheduled:assert (v.get(0x6c)<<8|v.get(0x6d))==entry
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
            assert all(m[a]==0 for a in range(0x4c00,0x4c04))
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
        # Execute original reset-clear prefix before supplying explicit configuration.
        initial=dict(m);m.clear();v.pc=0xcf44
        for _ in range(100000):
            if v.pc==0xcf52:break
            rc=ref.w2_step(C.byref(v));assert rc==0;steps+=1
        else:raise AssertionError('reset limit')
        assert m==dict.fromkeys(range(0x3000,0x4ff0),0)
        m.update(initial);m.update({0x34f7:1,0x7cfc:0,0x7a07:0,0x7a0f:0,0x7a17:0,0x632c:0})
        # Begin at an actual startup callback. Configuration and events remain explicit fixtures.
        m.update({0x7054:0x24,0x7058:0,0x4ff9:0,0x7cfd:0x40,0x35b2:0,0x35b3:0,0x7034:0,0x346c:0,2:0x10,0x6348:0xff,0x7095:2,0x7018:0,0x6922:0xff})
        run(0xdb95,0x8618,scheduled=False)
        run(0x8618,0x7f5d)
        m[0x35b2]=1;run(0x7f5d,0xc177)
        m[0x7cfc]=0x10;run(0xc177,0xb6d4)
        m[0x7098]=1;run(0xb6d4,0xdb2d)
        m[0x7e11]=0;run(0xdb2d,0xd873);run(0xd873,0xd2f1)
        m[0x7e09]=0;run(0xd2f1,0x8477)
        m.update({0x7098:1,0x6300:1,0x6304:1,0x6305:0x69,0x6306:0x96,0x630e:0x40})
        run(0x8477,0xd6cb);run(0xd6cb,0x8e9b);assert m[0x349c]==1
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
        capacities={0:7814037168,1:3907029168,2:1953514584}
        rotations={0:5400,1:7200,2:10000}
        def identify(context,word,first):
            global identifies
            run(0xc452,0xa11d);assert v.get(0x45)==1
            run(0xa11d,0xb70e);assert [m[a] for a in (0x6300,0x6302,0x6312)]==[1,0xec,context]
            m[0x7098]=0;m[0x632c]=0;run(0xb70e,0xb70e)
            m[0x7098]=0x20;m[0x630f]=0x40;run(0xb70e,0xba82);run(0xba82,0xb907);run(0xb907,0xb907)
            n=1234567 if first else capacities[context];rpm=rotations[context];trim=0 if first else context%2
            fields={0x3600:0x40,0x3604:word&255,0x3605:word>>8,0x36af:0x40,0x36ad:4,0x36b0:0x40,0x36b1:0 if transfer else 0x40,0x3752:trim,0x37b2:rpm&255,0x37b3:rpm>>8}
            fields.update({0x36c8+i:b for i,b in enumerate(n.to_bytes(6,'little'))});m.update(fields);m[0x6387]=0
            run(0xb907,0xd883);run(0xd883,0x5ccb);assert v.get(0x45)==0
            run(0x5ccb,(0xce0f if word==0x738c else 0xd0a7) if first else (0xc8fe if transfer else 0x4b5d));identifies+=1
        def identify_setup(entry,cmd,feature,nxt):
            global setup_commands
            run(entry,0xdd9a);run(0xdd9a,0xb8d0);assert m[0x6302]==cmd and m[0x6303]==feature
            m[0x7098]=1;m[0x630e]=0x40;m[0x630f]=0x41
            run(0xb8d0,0xd883);run(0xd883,nxt);setup_commands+=1
        for i,context in enumerate(expected_contexts):
            run(0x4b5d,0xc452);assert m[0x3513]==context and m[0x349c]==i+1
            identify(context,route,True)
            identify_setup(0xce0f if route==0x738c else 0xd0a7,0xef if route==0x738c else 0xe1,7 if route==0x738c else 0,0xd042);identify_setup(0xd042,0xef,2,0xc922);identify_setup(0xc922,0xb0,0xd8,0xc452)
            identify(context,0x738c,False)
            if transfer:identify_setup(0xc8fe,0xef,3,0x4b5d)
            assert v.get(0x45)==0
        run(0x4b5d,0xd883);assert v.get(0x34)==3 and v.get(0x44)==len(expected_contexts)
        run(0xd883,0xdf5c);run(0xdf5c,0xdf5c)
        for i,context in enumerate(expected_contexts):
            assert m[0x7a06+8*i]==context
            assert bytes(m[0x3e08+6*context+j] for j in range(6))==capacities[context].to_bytes(6,'little')
            published=capacities[i] if i in expected_contexts else 0
            assert bytes(m[0x4cfe+120*i+j] for j in range(6))==published.to_bytes(6,'little')
            assert bytes(m[0x4c79+7*i+j] for j in range(6))==published.to_bytes(6,'little')
            assert bytes(m[0x7a00+8*i+j] for j in range(6))==published.to_bytes(6,'little')
            if published!=capacities[context]:capacity_disagreements+=1
            # Execute original command ingress index extraction prefix only; not a whole USB request.
            m[0x780d]=i<<5;v.pc=0x55d1;tr.clear()
            for _ in range(32):
                if v.pc==0x55e4:break
                rc=ref.w2_step(C.byref(v));assert rc==0;steps+=1
            else:raise AssertionError('index extraction')
            assert tr==[('r',0x780d)] and v.get(0x40)==i and v.get(0x43)==context
            reads+=1
            # After the earlier admission check, execute the actual inquiry body and its buffer clear.
            m.update({0x35e0:1,0x35e1:0xb1,0x35e2:0,0x35e3:64})
            m.update(dict.fromkeys(range(0x3a00,0x3b00),0xa5))
            run(0x82da,0xdf5c,scheduled=False)
            assert m[0x3a01]==0xb1 and m[0x3a03]==0x3c and m[0x3a04]==0 and m[0x3a07]==2
            assert m[0x3a05]==(i%2 if i in expected_contexts else 0)
            assert (m[0x341c],m[0x341d])==(0,0x40)
            assert [a for k,a,*_ in tr if k=='r' and 0x3fa9<=a<=0x3fab]==[0x3fa9+i]
            if m[0x3a05] != context%2:mismatches+=1
            pages+=1
            # Bounded RC16 body after admission: explicitly supply arithmetic result.
            # Distinguish original staged operand from unmodelled peripheral calculation.
            assert bytes(m[0x4cfe+120*context+j] for j in range(6))==capacities[context].to_bytes(6,'little')
            m.update(dict.fromkeys(range(0x35e1,0x35ee),0));m[0x35ec]=32
            m.update({0x70c0+j:b for j,b in enumerate((capacities[context]-1).to_bytes(6,'little'))})
            run(0x4ff6,0xdf5c,scheduled=False)
            assert bytes(m[0x70b0+j] for j in range(6))==capacities[context].to_bytes(6,'little')
            assert [a for k,a,*_ in tr if k=='r' and 0x4cfe+120*context<=a<=0x4cfe+120*context+5]==list(range(0x4cfe+120*context,0x4cfe+120*context+6))
            assert int.from_bytes(bytes(m[0x3a00+j] for j in range(8)),'big')==capacities[context]-1
            assert int.from_bytes(bytes(m[0x3a08+j] for j in range(4)),'big')==512<<m[0x4c9a+120*context]
            assert (m[0x341c],m[0x341d])==(0,32)
            rc16_pages+=1
        key='dense' if expected_contexts==list(range(len(expected_contexts))) else 'sparse'
        counts[key]=counts.get(key,0)+1
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'callback_turns':turns,'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'synthetic_ti_events':events,'identifies':identifies,'setup_commands':setup_commands,'pages':pages,'rc16_pages':rc16_pages,'sparse_flag_disagreements':mismatches,'sparse_capacity_disagreements':capacity_disagreements,'scope':'connected startup callback to discovery, alternate IDENTIFY setup, B1 and RC16; synthetic event ingress and bounded caller prefixes, not full reset or physical mapping'},sort_keys=True,indent=2))
