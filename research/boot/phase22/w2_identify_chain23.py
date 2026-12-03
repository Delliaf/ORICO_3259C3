#!/usr/bin/env python3
"""Same-CPU original callback replay with explicit, synthetic peripheral events.
No device access, native core, scheduler or physical DMA implementation.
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
    for bank,psw,context,scenario in itertools.product(range(2),(0,8,16,24),(0,1),('initial','valid','observed_header','ata_error','poll_timeout','transfer_timeout')):
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65];cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.code=cb;v.code_size=len(code);v.put(0x81,0x6f);v.put(0xd0,psw);v.put(0xa8,0x80);v.put(0x47,0x0e);v.put(0x34,1 if scenario=='initial' else 2)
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
                pc=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(scenario,hex(pc),rc);steps+=1
                if pc==0xdce1:tx.append(v.get(0x99))
            else:raise AssertionError(('limit',scenario,hex(v.pc)))
            assert v.get(0x81)==0x6f;turns+=1
            return v.get(0x6c)<<8|v.get(0x6d)
        assert run(0xc452)==0xa11d and v.get(0x45)==1 and bytes(m.get(a,0) for a in range(0x3424,0x3426))==b'\x5c\xcb'
        assert run(0xa11d)==0xb70e and m[0x6302]==0xec and m[0x6312]==context and m[0x3464]==1
        # First poll sees explicitly supplied not-ready status, then a later event.
        m[0x7098]=0;m[0x632c]=0
        assert run(0xb70e)==0xb70e
        if scenario=='poll_timeout':
            m[0x7e2d]=0;assert run(0xb70e)==0xcbad and m[0x3414]&2
        else:
            m[0x7098]=0x20;m[0x630f]=0x41 if scenario=='ata_error' else 0x40
            assert run(0xb70e)==0xba82
            if scenario=='ata_error':assert run(0xba82)==0xcbad and m[0x3414]&4
            else:
                assert run(0xba82)==0xb907 and m[0x6387]==1
                assert run(0xb907)==0xb907
                if scenario=='transfer_timeout':
                    m[0x7e19]=0;assert run(0xb907)==0xcbad and m[0x3414]&8
                else:
                    # External buffer population is a fixture, not a modeled SATA DMA.
                    fields={0x3600:0x22 if scenario=='observed_header' else 0x40,0x3604:0x78 if scenario=='observed_header' else 0x8c,0x3605:0 if scenario=='observed_header' else 0x73,0x36af:0x40,0x36ad:4,0x36b0:0x40,0x36b1:0x40,0x3752:1,0x37b2:0x18,0x37b3:0x15}
                    fields.update({0x36c8+i:b for i,b in enumerate((7814037168).to_bytes(6,'little'))});m.update(fields);m[0x6387]=0
                    assert run(0xb907)==0xd883 and run(0xd883)==0x5ccb and v.get(0x45)==0
                    marker=len(tr);end=run(0x5ccb);parser=tr[marker:]
                    assert not any(0x4c00<=t[1]<=0x4c03 or 0x37b2<=t[1]<=0x37b3 for t in parser)
                    if scenario=='initial':assert end==0xce0f and v.get(0x45)==3
                    elif scenario=='observed_header':assert end==0xcbad and m[0x3415]&2
                    else:
                        assert end==0x4b5d and m[0x3fa9+context]==1
                        assert bytes(m[0x3e08+6*context+i] for i in range(6))==(7814037168).to_bytes(6,'little')
                        assert bytes(m[0x4cfe+120*context+i] for i in range(6))==(7814037168).to_bytes(6,'little')
                    assert tx==[0x64,0x7c]
        if scenario in ('ata_error','poll_timeout','transfer_timeout'):assert not tx
        counts[scenario]=counts.get(scenario,0)+1;reads+=sum(t[0]=='r' for t in tr);writes+=sum(t[0]=='w' for t in tr)
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'callback_turns':turns,'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'synthetic_ti_events':events,'scope':'same CPU original generated reference; explicit host-driven callbacks and peripheral fixtures, no physical DMA'},sort_keys=True,indent=2))
