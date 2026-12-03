#!/usr/bin/env python3
"""Same-CPU two-IDENTIFY replay including setup commands.
No device access, native core, scheduler or physical DMA implementation.
"""
import ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
counts={};steps=reads=writes=events=turns=0;setup_commands=0;second_identify=0
with tempfile.TemporaryDirectory() as td:
    lib=pathlib.Path(td)/'ref.so'
    subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(lib)],check=True)
    ref=C.CDLL(str(lib));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    for bank,psw,context,route,fault in itertools.product(range(2),(0,8,16,24),(0,1),(0x738c,0x8c73),('none','setup1_status','setup2_timeout','setup3_status','second_invalid')):
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65];cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.code=cb;v.code_size=len(code);v.put(0x81,0x6f);v.put(0xd0,psw);v.put(0xa8,0x80);v.put(0x47,0x0e);v.put(0x34,1)
        m={0x3513:context,0x3450:2,0x349c:context,0x3510:0,0x3511:1,0x34f7:1};tr=[];tx=[]
        @R
        def rd(_,addr,p):tr.append(('r',addr));p[0]=m.get(addr,0);return 0
        @W
        def wr(_,addr,value):tr.append(('w',addr,value));m[addr]=value;return 0
        v.xread=rd;v.xwrite=wr
        def run(entry):
            global steps,events,turns
            assert v.get(0x81)==0x6f
            v.pc=entry;v.push_pc(0xffff);v.put(0x6c,entry>>8);v.put(0x6d,entry&255)
            for i in range(20000):
                if v.pc==0xffff:break
                if v.pc==0xdcd9:
                    assert not v.get(0x98)&2
                    for _ in range(4):assert ref.w2_step(C.byref(v))==0;steps+=1
                    assert v.pc==0xdcd9;v.put(0x98,v.get(0x98)|2);events+=1
                pc=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(fault,hex(pc),rc);steps+=1
                if pc==0xdce1:tx.append(v.get(0x99))
            else:raise AssertionError(('limit',fault,hex(v.pc)))
            assert v.get(0x81)==0x6f;turns+=1
            return v.get(0x6c)<<8|v.get(0x6d)
        def identify(word,count,rpm,trim):
            assert run(0xc452)==0xa11d and v.get(0x45)==1
            assert run(0xa11d)==0xb70e and m[0x6302]==0xec and m[0x6312]==context
            m[0x7098]=0;m[0x632c]=0
            assert run(0xb70e)==0xb70e
            m[0x7098]=0x20;m[0x630f]=0x40
            assert run(0xb70e)==0xba82 and run(0xba82)==0xb907
            assert run(0xb907)==0xb907
            # Distinct external transfer fixture, never a claim of actual DMA.
            fields={0x3600:0x40,0x3604:word&255,0x3605:word>>8,0x36af:0x40,0x36ad:4,0x36b0:0x40,0x36b1:0x40,0x3752:trim,0x37b2:rpm&255,0x37b3:rpm>>8}
            fields.update({0x36c8+i:b for i,b in enumerate(count.to_bytes(6,'little'))});m.update(fields);m[0x6387]=0
            assert run(0xb907)==0xd883 and run(0xd883)==0x5ccb and v.get(0x45)==0
            return run(0x5ccb)
        # First IDENTIFY has deliberately different count/RPM/TRIM from second.
        first=identify(route,1234567,7200,0)
        assert first==(0xce0f if route==0x738c else 0xd0a7) and v.get(0x45)==3
        assert bytes(m[a] for a in range(0x3424,0x342a))==bytes.fromhex('d042c922c452')
        expected=[(first,0xef if first==0xce0f else 0xe1,7 if first==0xce0f else 0,0xd042),(0xd042,0xef,2,0xc922),(0xc922,0xb0,0xd8,0xc452)]
        halted=False
        for i,(entry,cmd,feature,nxt) in enumerate(expected,1):
            assert run(entry)==0xdd9a and v.get(0x34)==2
            assert run(0xdd9a)==0xb8d0 and m[0x6302]==cmd and m[0x6303]==feature and m[0x6312]==context
            if entry==0xc922:assert (m[0x6305],m[0x6306])==(0x4f,0xc2)
            setup_commands+=1
            # Data-completion bit alone does not satisfy this poll.
            m[0x7098]=0x20
            assert run(0xb8d0)==0xb8d0
            if fault=='setup2_timeout' and i==2:
                m[0x7e2d]=0;assert run(0xb8d0)==0xcbad and m[0x3414]&0x20;halted=True;break
            m[0x7098]=1;m[0x630e]=0x41 if (fault=='setup1_status' and i==1 or fault=='setup3_status' and i==3) else 0x40
            m[0x630f]=0x41 if m[0x630e]==0x40 else 0x40
            if m[0x630e]==0x41:
                assert run(0xb8d0)==0xcbad and m[0x3414]&0x40;halted=True;break
            assert run(0xb8d0)==0xd883 and run(0xd883)==nxt and v.get(0x45)==3-i
        if not halted:
            second_identify+=1
            end=identify(0x78 if fault=='second_invalid' else 0x738c,7814037168,5400,1)
            if fault=='second_invalid':assert end==0xcbad and m[0x3415]&2
            else:
                assert end==0x4b5d and m[0x3fa9+context]==1
                for base in (0x3e08+6*context,0x4cfe+120*context):assert bytes(m[base+i] for i in range(6))==(7814037168).to_bytes(6,'little')
            assert tx==[0x64,0x7c,0x7c,0x7c,0x7c,0x64,0x7c]
        else:assert fault in ('setup1_status','setup2_timeout','setup3_status')
        assert not any(0x4c00<=t[1]<=0x4c03 for t in tr)
        counts[fault]=counts.get(fault,0)+1;reads+=sum(t[0]=='r' for t in tr);writes+=sum(t[0]=='w' for t in tr)
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'setup_commands':setup_commands,'second_identify':second_identify,'callback_turns':turns,'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'synthetic_ti_events':events,'scope':'same CPU original generated reference; external callback driver and peripheral fixtures'},sort_keys=True,indent=2))
