#!/usr/bin/env python3
"""Connected original W2 discovery descriptor and registration witness.
Owner-local inputs only; no physical access or target execution.
"""
import ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
counts={};steps=reads=writes=events=turns=0
with tempfile.TemporaryDirectory() as td:
    lib=pathlib.Path(td)/'ref.so'
    subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(lib)],check=True)
    ref=C.CDLL(str(lib));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    for bank,psw,owner,fault in itertools.product(range(2),(0,8,16,24),(0,1,2,3,16,255),('success','initial_timeout','initial_bad','second_timeout','second_bad','probe_timeout','probe_bad','register_timeout','register_bad','post_timeout','signature_reject')):
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65];cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.code=cb;v.code_size=len(code);v.put(0x81,0x6f);v.put(0xd0,psw);v.put(0xa8,0x81);v.put(0x6c,0xc1);v.put(0x6d,0xa3)
        m={0x3513:owner,0x3450:0,0x34a0:3,0x3414:0x80,0x3416:0x80,0x6922:0xff,0x7098:0,0x7e11:0,0x7e2d:0,**dict.fromkeys(range(0x3424,0x343e),0),**dict.fromkeys(range(0x6300,0x6314),0),**dict.fromkeys(range(0x4c00,0x4c04),0x5a)}
        tr=[];tx=[]
        @R
        def rd(_,a,p):
            tr.append(('r',a))
            if a not in m:return 1
            p[0]=m[a];return 0
        @W
        def wr(_,a,val):tr.append(('w',a,val));m[a]=val;return 0
        v.xread=rd;v.xwrite=wr
        def run(entry,expected):
            global steps,events,turns
            assert v.get(0x6c)<<8|v.get(0x6d)==entry
            v.pc=entry;v.push_pc(0xffff)
            for i in range(5000):
                if v.pc==0xffff:break
                if v.pc==0xdcd9:
                    assert not v.get(0x98)&2;v.put(0x98,v.get(0x98)|2);events+=1
                pc=v.pc;assert ref.w2_step(C.byref(v))==0,(hex(pc),fault);steps+=1
                if pc==0xdce1:tx.append(v.get(0x99))
            else:raise AssertionError(('limit',hex(v.pc)))
            assert v.get(0x81)==0x6f and (v.get(0x6c)<<8|v.get(0x6d))==expected,(hex(entry),hex(expected),hex(v.get(0x6c)<<8|v.get(0x6d)))
            assert v.get(0xa8)==0x81
            turns+=1
        def submit(entry,command,count,feature):
            poll=0xac68 if entry==0xd307 else 0xb539
            run(entry,poll)
            assert [m[a] for a in range(0x6300,0x630c)]==[m[a] for a in range(0x342c,0x3438)]
            assert [m[a] for a in range(0x6310,0x6314)]==[8,0,15,0x27]
            assert (m[0x6300],m[0x6302],m[0x6303],m[0x6307],m[0x630b])==(count,command,feature,(owner-1)&255,0)
            assert m[0x7e2d]==5 and m[0x7018]==0x21
            return poll
        def poll(entry,nextpc,kind,signature=0):
            m[0x7098]=0x20;m[0x7e2d]=5;run(entry,entry)
            if fault==kind+'_timeout':
                m[0x7e2d]=0;run(entry,0xcbad);return False
            # Explicit synthetic completion; opposite byte has a contradictory status.
            m.update({0x7098:1,0x6300:signature,0x630e:0x41 if fault==kind+'_bad' else 0x40,0x630f:0x40 if fault==kind+'_bad' else 0x41})
            if fault==kind+'_bad':run(entry,0xcbad);return False
            run(entry,nextpc);assert all(m[a]==0 for a in range(0x6300,0x6313));return True
        run(0xc1a3,0xd31d);assert m[0x349f]==(owner-1)&255 and v.get(0x45)==1
        submit(0xd31d,0xe8,1,2)
        if poll(0xb539,0xd883,'initial'):
            run(0xd883,0xc2fe);run(0xc2fe,0xd31d);assert v.get(0x45)==1
            submit(0xd31d,0xe8,0,2)
            if poll(0xb539,0xd883,'second'):
                run(0xd883,0xdb54);run(0xdb54,0xa3e2);assert m[0x7e11]==10
                run(0xa3e2,0xa3e2);m[0x7e11]=0;run(0xa3e2,0xd307)
                submit(0xd307,0xe4,0,0)
                target=0x9689 if owner==16 else 0x9ba3
                if poll(0xac68,target,'probe',0x12 if fault=='signature_reject' else 0x13):
                    if target==0x9ba3:
                        if fault=='signature_reject':run(target,0xba16);assert m[0x3450]==0
                        else:
                            run(target,0xc4ce);assert m[0x3450]==1 and m[0x3510]==(owner-1)&255 and v.get(0x45)==2
                            run(0xc4ce,0xd31d);submit(0xd31d,0xe8,0xff,1)
                            if poll(0xb539,0xd883,'register'):
                                run(0xd883,0xdb61);run(0xdb61,0xc1cf);assert m[0x7e2d]==30
                                m[0x7098]=0x20;run(0xc1cf,0xc1cf)
                                if fault=='post_timeout':m[0x7e2d]=0;run(0xc1cf,0xcbad)
                                else:m[0x7098]=1;run(0xc1cf,0xd883);run(0xd883,0xba16);assert v.get(0x45)==0
        end=v.get(0x6c)<<8|v.get(0x6d)
        if end==0xcbad:
            run(0xcbad,0xdf5d);assert v.get(0x34)==4
            errorbit={'initial_timeout':0x10,'second_timeout':0x10,'register_timeout':0x10,'initial_bad':0x20,'second_bad':0x20,'register_bad':0x20,'probe_timeout':4,'probe_bad':8,'post_timeout':1}[fault]
            assert m[0x3414 if fault=='post_timeout' else 0x3416]==0x80|errorbit
            registered=fault in ('register_timeout','register_bad','post_timeout')
            assert m[0x3450]==int(registered)
            if registered:assert m[0x3510]==(owner-1)&255
        assert all(m[a]==0x5a for a in range(0x4c00,0x4c04))
        key=f'{fault}:{end:04X}';counts[key]=counts.get(key,0)+1
        reads+=sum(t[0]=='r' for t in tr);writes+=sum(t[0]=='w' for t in tr)
print(json.dumps({'cases':counts,'sessions':sum(counts.values()),'callback_turns':turns,'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'synthetic_ti_events':events,'scope':'connected original reference; explicit descriptor completions; no physical port mapping or IRQ proof'},sort_keys=True,indent=2))
