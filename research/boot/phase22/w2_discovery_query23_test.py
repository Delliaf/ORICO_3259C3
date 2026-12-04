#!/usr/bin/env python3
"""Logical C differential and connected discovery-limit reference witness."""
import ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
class Query(C.Structure):
    _fields_=[('next',C.c_uint16),('depth',C.c_uint8)]
counts={};steps=reads=writes=turns=events=0
with tempfile.TemporaryDirectory() as td:
    td=pathlib.Path(td);flags=['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared']
    subprocess.run(flags+['-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(td/'ref.so')],check=True)
    adapter=td/'adapter.c';adapter.write_text('#include <stdint.h>\ntypedef uint8_t(*R)(uint16_t);typedef void(*W)(uint16_t,uint8_t);static R r;static W w;void init(R a,W b){r=a;w=b;}uint8_t jm_xread(uint16_t a){return r(a);}void jm_xwrite(uint16_t a,uint8_t b){w(a,b);}')
    subprocess.run(flags+[str(pathlib.Path(__file__).with_name('jm_w2_discovery_query23.c')),str(adapter),'-o',str(td/'model.so')],check=True)
    ref=C.CDLL(str(td/'ref.so'));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    model=C.CDLL(str(td/'model.so'));RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8);model.init.argtypes=[RX,WX];model.jm_discovery_query.argtypes=[C.POINTER(Query)];model.jm_discovery_query.restype=None
    def session(bank,psw,idx,depth,ie):
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65];cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.code=cb;v.code_size=len(code)
        for k,z in ((0x81,0x6f),(0xd0,psw),(0xa8,ie),(0xe8,0x12),(0x45,depth),(0x6c,0x8e),(0x6d,0x9b)):v.put(k,z)
        a={0x349c:idx,0x349d:0xa5,0x349e:0x5a,0x349f:0x12,0x3513:0x32,0x34a0:0xa5,0x3416:0x80,0x3417:0x80,0x7098:0,**{j:(j&255)^0x5a for j in range(0x3424,0x343e)},**dict.fromkeys(range(0x6300,0x6314),0),**dict.fromkeys(range(0x4c00,0x4c04),0x5a)};b=dict(a);tr=[];tm=[];tx=[]
        @R
        def rd(_,addr,p):
            tr.append(('r',addr))
            if addr not in a:return 1
            p[0]=a[addr];return 0
        @W
        def wr(_,addr,value):tr.append(('w',addr,value));a[addr]=value;return 0
        @RX
        def mr(addr):tm.append(('r',addr));return b[addr]
        @WX
        def mw(addr,value):tm.append(('w',addr,value));b[addr]=value
        v.xread=rd;v.xwrite=wr;model.init(mr,mw)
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
            else:raise AssertionError(('limit',hex(v.pc)))
            assert (v.get(0x6c)<<8|v.get(0x6d))==expected
            assert v.get(0x81)==0x6f and v.get(0xa8)==ie and v.get(0xe8)==0x12
            assert all(a[j]==0x5a for j in range(0x4c00,0x4c04))
            turns+=1;reads+=sum(t[0]=='r' for t in tr);writes+=sum(t[0]=='w' for t in tr)
        s=Query(0x8e9b,depth);model.jm_discovery_query(C.byref(s));run(0x8e9b,s.next)
        assert tr==tm and a==b and v.get(0x45)==s.depth and not tx,(idx,tr,tm)
        return v,a,run
    for bank,psw,idx,depth,ie in itertools.product(range(2),(0,8,16,24),range(256),(0,3),(0,0x81)):
        session(bank,psw,idx,depth,ie);counts['query_differential']=counts.get('query_differential',0)+1
    for bank,psw,limit,fault in itertools.product(range(2),(0,8,16,24),range(256),('success','bad','timeout')):
        v,a,run=session(bank,psw,2,3,0x81)
        assert a[0x349e]==2 and v.get(0x45)==1
        run(0xd307,0xac68)
        assert [a[j] for j in (0x6300,0x6302,0x6303,0x6307,0x630b,0x6312)]==[0,0xe4,2,0x0f,0,0x0f]
        a[0x7098]=0x20;run(0xac68,0xac68)
        if fault=='timeout':
            a[0x7e2d]=0;run(0xac68,0xcbad);assert a[0x3416]==0x84 and a[0x34a0]==0xa5
        elif fault=='bad':
            a.update({0x7098:1,0x6300:limit,0x630e:0x41});run(0xac68,0xcbad);assert a[0x3416]==0x88 and a[0x34a0]==0xa5
        else:
            a.update({0x7098:1,0x6300:limit,0x630e:0x40});run(0xac68,0x9689);run(0x9689,0xd883)
            assert a[0x34a0]==limit and a[0x3417]==0x80
            run(0xd883,0xd6cb);run(0xd6cb,0x8e9b);assert a[0x349c]==3
            run(0x8e9b,0xd31d);assert a[0x349e]==0x21 and a[0x3513]==0 and v.get(0x45)==1
            assert a[0x3424]==0xba and a[0x3425]==0x16 and a[0x3431]==1
            run(0xd31d,0xb539);assert [a[j] for j in (0x6302,0x6303,0x6305,0x6307,0x6312)]==[0xe8,0x21,1,0x0f,0x0f]
        counts[f'limit_{fault}']=counts.get(f'limit_{fault}',0)+1
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'callback_turns':turns,'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'synthetic_ti_events':events,'scope':'host logical query differential and connected original limit witness; synthetic events, no physical mapping or IRQ proof'},sort_keys=True,indent=2))
