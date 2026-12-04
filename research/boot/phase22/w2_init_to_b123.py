#!/usr/bin/env python3
"""Same-CPU reset clear, context iteration, IDENTIFY and VPD B1 replay.
No device access, native core, scheduler or physical DMA implementation.
"""
import ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
counts={};steps=reads=writes=events=turns=0;setup_commands=identifies=vpd_cases=0; rpm_writes=0
with tempfile.TemporaryDirectory() as td:
    lib=pathlib.Path(td)/'ref.so'
    subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(lib)],check=True)
    ref=C.CDLL(str(lib));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    for bank,psw,total,order,transfer,trim_mask,route in itertools.product(range(2),(0,8,16,24),(1,2),(0,1),(0,1),(0,1,2,3),(0x738c,0x8c73)):
        if total==1 and (order or trim_mask>1):continue
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65];cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.code=cb;v.code_size=len(code);v.put(0x81,0x6f);v.put(0xd0,psw);v.put(0xa8,0x80);v.put(0x47,0x0e)
        m={};tr=[];tx=[];missing=[]
        @R
        def rd(_,addr,p):
            tr.append(('r',addr))
            if addr not in m:missing.append((v.pc,addr));return 1
            p[0]=m[addr];return 0
        @W
        def wr(_,addr,value):tr.append(('w',addr,value));m[addr]=value;return 0
        v.xread=rd;v.xwrite=wr
        def execute(stop):
            global steps,events
            for i in range(100000):
                if v.pc==stop:return
                if v.pc==0xdcd9:
                    assert not v.get(0x98)&2
                    v.put(0x98,v.get(0x98)|2);events+=1
                pc=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(hex(pc),rc,missing[-1:]);steps+=1
                if pc==0xdce1:tx.append(v.get(0x99))
            raise AssertionError(('limit',hex(v.pc),hex(stop)))
        def run(entry,*,scheduled=True):
            global turns
            assert v.get(0x81)==0x6f
            if scheduled:assert (v.get(0x6c)<<8|v.get(0x6d))==entry,(hex(entry),hex(v.get(0x6c)<<8|v.get(0x6d)))
            v.pc=entry;v.push_pc(0xffff);execute(0xffff);assert v.get(0x81)==0x6f;turns+=1
            return v.get(0x6c)<<8|v.get(0x6d)
        # Execute actual reset-clear prefix, not whole boot. Then provide configuration.
        v.pc=0xcf44;execute(0xcf52)
        assert len(tr)==8176 and m==dict.fromkeys(range(0x3000,0x4ff0),0)
        tr.clear();m.update({0x3450:total,0x3510:order,0x3511:1-order,0x3512:0,0x34f7:1,0x7cff:0,0x7cfc:0,0x7a07:0,0x7a0f:0,0x7098:0,0x632c:0})
        # Explicit initial descriptor response bytes; never claim fresh completion until event below.
        m.update(dict.fromkeys(range(0x6300,0x6314),0))
        v.put(0x6c,0x4b);v.put(0x6d,0x5d)
        capacities={0:7814037168,1:3907029168};rotations={0:5400,1:7200}
        def identify(context,word,first):
            global identifies
            assert run(0xc452)==0xa11d and v.get(0x45)==1
            assert run(0xa11d)==0xb70e and m[0x6302]==0xec and m[0x6312]==context
            m[0x7098]=0;m[0x632c]=0
            assert run(0xb70e)==0xb70e
            m[0x7098]=0x20;m[0x630f]=0x40
            assert run(0xb70e)==0xba82 and run(0xba82)==0xb907
            assert run(0xb907)==0xb907
            # Distinct synthetic ATA transfer at explicit completion boundary.
            n=1234567 if first else capacities[context];rpm=rotations[context];trim=0 if first else (trim_mask>>context)&1
            fields={0x3600:0x40,0x3604:word&255,0x3605:word>>8,0x36af:0x40,0x36ad:4,0x36b0:0x40,0x36b1:0 if transfer else 0x40,0x3752:trim,0x37b2:rpm&255,0x37b3:rpm>>8}
            fields.update({0x36c8+i:b for i,b in enumerate(n.to_bytes(6,'little'))});m.update(fields);m[0x6387]=0
            assert run(0xb907)==0xd883 and run(0xd883)==0x5ccb and v.get(0x45)==0
            identifies+=1;return run(0x5ccb)
        def setup(entry,cmd,feature,nxt):
            global setup_commands
            assert run(entry)==0xdd9a
            assert run(0xdd9a)==0xb8d0 and m[0x6302]==cmd and m[0x6303]==feature
            if entry==0xc8fe:assert m[0x6300]==0x46
            m[0x7098]=0x20;assert run(0xb8d0)==0xb8d0
            m[0x7098]=1;m[0x630e]=0x40;m[0x630f]=0x41
            assert run(0xb8d0)==0xd883 and run(0xd883)==nxt
            setup_commands+=1
        for i in range(total):
            context=order if i==0 else 1-order
            assert run(0x4b5d)==0xc452 and m[0x3513]==context and m[0x349c]==i+1
            first=identify(context,route,True)
            assert first==(0xce0f if route==0x738c else 0xd0a7) and v.get(0x45)==3
            setup(first,0xef if first==0xce0f else 0xe1,7 if first==0xce0f else 0,0xd042)
            setup(0xd042,0xef,2,0xc922);setup(0xc922,0xb0,0xd8,0xc452)
            assert identify(context,0x738c,False)==(0xc8fe if transfer else 0x4b5d)
            if transfer:setup(0xc8fe,0xef,3,0x4b5d)
            assert v.get(0x45)==0
        assert run(0x4b5d)==0xd883 and v.get(0x34)==3 and v.get(0x44)==total
        assert run(0xd883)==0xdf5c;assert run(0xdf5c)==0xdf5c
        assert bytes(tx[-7:])==b'\n\rrdy\n\r'
        assert not any(t[0]=='w' and 0x4c00<=t[1]<=0x4c03 for t in tr)
        for i in range(total):
            assert bytes(m[0x4cfe+120*i+j] for j in range(6))==capacities[i].to_bytes(6,'little')
            assert bytes(m[0x4c79+7*i+j] for j in range(6))==capacities[i].to_bytes(6,'little')
            assert bytes(m[0x7a00+8*i+j] for j in range(6))==capacities[i].to_bytes(6,'little')
            assert m[0x3fa9+i]==(trim_mask>>i)&1
            # Supply only page selector / logical index, with explicitly fresh zero response buffer.
            m[0x35e1]=0xb1;v.put(0x40,i);m.update(dict.fromkeys(range(0x3a00,0x3a40),0))
            before=len(tr);run(0x1e99,scheduled=False)
            assert m[0x3a01]==0xb1 and m[0x3a03]==0x3c and m[0x3a04]==0 and m[0x3a05]==(trim_mask>>i)&1 and m[0x3a07]==2
            assert (m[0x341c],m[0x341d])==(0,0x40)
            expected=[0x3fa9+i] if (trim_mask>>i)&1 else [0x3fa9+i,0x4c00+2*i,0x4c01+2*i]
            assert [a for k,a,*_ in tr[before:] if k=='r' and (0x4c00<=a<=0x4c03 or 0x3fa9<=a<=0x3faa)]==expected
            vpd_cases+=1
        assert not missing
        counts[str(total)]=counts.get(str(total),0)+1
        reads+=sum(t[0]=='r' for t in tr);writes+=sum(t[0]=='w' for t in tr);rpm_writes+=sum(t[0]=='w' and 0x4c00<=t[1]<=0x4c03 for t in tr)
print(json.dumps({'cases_by_context_count':counts,'sessions':sum(counts.values()),'identifies':identifies,'setup_commands':setup_commands,'vpd_b1_pages':vpd_cases,'callback_turns':turns,'ordered_reads':reads,'ordered_writes_excluding_reset':writes,'original_translation_steps_including_reset':steps,'synthetic_ti_events':events,'rpm_writes_after_reset':rpm_writes,'scope':'same CPU original generated reference; explicit configuration, ATA events and VPD input; no physical scheduler or transport'},sort_keys=True,indent=2))
