#!/usr/bin/env python3
"""Connected original W2 admission and signature handling.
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
    for bank,psw,config,flag,mode in itertools.product(range(2),(0,8,16,24),(0,1,7,15,16,255),(0,0x10),(0,1,2,3)):
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65];cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.code=cb;v.code_size=len(code);v.put(0x81,0x6f);v.put(0xd0,psw);v.put(0xa8,1)
        m={0x7054:0x24,0x7058:flag,0x4ff9:config,0x7cff:mode,0x7cfd:0x40};tr=[];tx=[]
        @R
        def rd(_,a,p):
            tr.append(('r',a))
            if a not in m:return 1
            p[0]=m[a];return 0
        @W
        def wr(_,a,val):tr.append(('w',a,val));m[a]=val;return 0
        v.xread=rd;v.xwrite=wr
        v.pc=0x8618;v.push_pc(0xffff)
        for i in range(5000):
            if v.pc==0xffff:break
            if v.pc==0xdcd9:
                assert not v.get(0x98)&2;v.put(0x98,v.get(0x98)|2);events+=1
            pc=v.pc;assert ref.w2_step(C.byref(v))==0,hex(pc);steps+=1
            if pc==0xdce1:tx.append(v.get(0x99))
        else:raise AssertionError('limit')
        val=((config&15)<<4)|int(not flag&0x10)
        expected=[('w',a,0) for a in range(0x7cd8,0x7ce0)]+[('r',0x7054),('w',0x7054,0x34),('w',0x7c04,0x44),('r',0x7058),('w',0x4ff8,int(not flag&0x10)),('r',0x4ff9),('r',0x4ff8),('w',0x3463,val),('w',0x7cd8,val),('r',0x7cd8),('w',0x35b2,0),('w',0x35b3,0),('r',0x7cff)]+([('r',0x7cfd),('w',0x7cfd,0x7f)] if mode==2 else [])+[('w',0x7ce1,1),('r',0x7cff)]+([('r',0x7cfd),('w',0x7cfd,0x1e)] if mode==2 else [])+[('w',0x7e26,250)]
        assert tr==expected,(tr,expected)
        assert bytes(tx)==b'\n\rfw='+f'{val:02X} '.encode(),bytes(tx)
        assert v.get(0xa8)==0x81 and v.get(0x81)==0x6f and (v.get(0x6c)<<8|v.get(0x6d))==0x7f5d
        counts['8618']=counts.get('8618',0)+1;turns+=1
        reads+=sum(t[0]=='r' for t in tr);writes+=sum(t[0]=='w' for t in tr)
    for bank,psw,ie,kind in itertools.product(range(2),(0,8,16,24),(0,0x81),('not_admitted','retry','initial_timeout','pm','single','bad_signature','final_timeout','single_bad_status')):
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65];cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.code=cb;v.code_size=len(code);v.put(0x81,0x6f);v.put(0xd0,psw);v.put(0xa8,ie);v.put(0xe8,0x12);v.put(0x6c,0xc1);v.put(0x6d,0x77)
        m={0x7095:0 if kind=='not_admitted' else 2,0x7cfc:0x10,0x7098:0,0x3414:1,0x3415:2,0x3416:4,0x3450:0,0x349c:0xa5,0x6922:0xff,**{a:a&255 for a in range(0x6300,0x6314)},**dict.fromkeys(range(0x4c00,0x4c04),0x5a)};tr=[];tx=[]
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
                pc=v.pc;assert ref.w2_step(C.byref(v))==0,(hex(pc),kind);steps+=1
                if pc==0xdce1:tx.append(v.get(0x99))
            else:raise AssertionError('limit')
            assert v.get(0x81)==0x6f and (v.get(0x6c)<<8|v.get(0x6d))==expected
            assert v.get(0xa8)==ie and v.get(0xe8)==0x12;turns+=1
        if kind=='not_admitted':run(0xc177,0xc177)
        else:
            run(0xc177,0xb6d4);assert m[0x7e2d]==30 and m[0x7018]==255
            run(0xb6d4,0xb6d4);m[0x7e2d]=0
            if kind in ('retry','initial_timeout'):
                m[0x7095]=0 if kind=='retry' else 2;run(0xb6d4,0xc177 if kind=='retry' else 0xcbad);assert m[0x3416]==0x44
                if kind=='retry':m[0x7095]=2;run(0xc177,0xb6d4);assert m[0x3416]==0x44
            else:
                m[0x7098]=1;run(0xb6d4,0xdb2d);assert m[0x7e11]==10
                run(0xdb2d,0xdb2d);m[0x7e11]=0;run(0xdb2d,0xd873);run(0xd873,0xd2f1)
                assert [m[a] for a in range(0x6310,0x6314)]==[0,4,15,39] and m[0x7e09]==50
                run(0xd2f1,0xd2f1);m[0x7e09]=0;run(0xd2f1,0x8477)
                assert [m[a] for a in range(0x6310,0x6314)]==[0,0,15,39] and m[0x7e2d]==5
                m[0x7098]=0x20;run(0x8477,0x8477)
                if kind=='final_timeout':m[0x7e2d]=0;run(0x8477,0xcbad);assert m[0x3414]==0x81
                else:
                    m.update({0x7098:1,0x6300:1,0x6304:1,0x6305:0x69 if kind=='pm' else 0,0x6306:0x96 if kind=='pm' else 0,0x630d:0 if kind=='bad_signature' else 1,0x630e:0x41 if kind=='single_bad_status' else 0x40})
                    if kind=='pm':run(0x8477,0xd6cb);assert m[0x349c]==0;run(0xd6cb,0x8e9b);assert m[0x349c]==1
                    elif kind=='bad_signature':run(0x8477,0xcbad);assert m[0x3415]==0x82
                    else:run(0x8477,0xbc88);assert m[0x3450]==1 and bytes(tx[-5:])==b'smhdd'
            if v.get(0x6c)<<8|v.get(0x6d)==0xcbad:run(0xcbad,0xdf5d);assert v.get(0x34)==4
        assert all(m[a]==0x5a for a in range(0x4c00,0x4c04))
        counts[kind]=counts.get(kind,0)+1
        reads+=sum(t[0]=='r' for t in tr);writes+=sum(t[0]=='w' for t in tr)
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'callback_turns':turns,'ordered_reads':reads,'ordered_writes':writes,'original_translation_steps':steps,'synthetic_ti_events':events,'scope':'bounded original startup and connected admission; explicit observations; no physical port mapping or IRQ proof'},sort_keys=True,indent=2))
