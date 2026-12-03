#!/usr/bin/env python3
"""Owner-local original A5CD/B69E/B974 retirement contract. No device I/O."""
import argparse, ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile, zipfile
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
ZIP='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
LIFT='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
VMHASH='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()

def run(backup,root,wrong_oracle=False):
    assert sha(backup)==ZIP
    with zipfile.ZipFile(backup) as z:raw=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))]
    assert len(raw)==2 and raw[0]==raw[1] and hashlib.sha256(raw[0]).hexdigest()==BASE
    code=[raw[0][i:i+0xdf65] for i in (0x10000,0x30000)];assert code[0]==code[1]
    lift=root/'phase15/out/w2_lift_LOCAL.c';assert sha(lift)==LIFT and sha(root/'phase10/vm_w1.py')==VMHASH
    sys.path[:0]=[str(root/'phase14'),str(root/'phase10')]
    from test_lift import CPU,R,W,TraceList
    from vm_w1 import VM
    steps=reads=writes=0;counts={}
    def inc(k):counts[k]=counts.get(k,0)+1
    with tempfile.TemporaryDirectory() as td:
        lib=pathlib.Path(td)/'ref.so';subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(lib)],check=True)
        ref=C.CDLL(str(lib));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
        for bank,rb,owner,observed,tagflag,portflag,zero in itertools.product(range(2),range(4),range(8),range(8),(0,1),(0,1),(0,1)):
            # Begin AFTER candidate IU was staged. The tag and owner are seeded,
            # the observed register is deliberately varied independently.
            d={0x81:0x6f,0xd0:rb*8,0x40:owner,0x43:owner^1,0x42:1,0x5c:0xa5,0x5d:0x8d,0x24:0x58}
            m={0x4b0c:0xa5,0x4b12:0x12,0x4b13:0x34,0x4b16:2,0x1486:2,0x780a:0,0x780b:0,0x781b:0x20 if tagflag else 0x1b,0x7806:0xaa,0x780d:(observed<<5)|0x15,0x78e0:0,0x78e1:0,0x780c:2*portflag,0x780e:0,0x780f:0,0x7808:0,0x006b:0,0x50e5:0,0x3fcf:0,0x4b0d:0x55,0x4b0e:0x55,0x008b:0x77,0x50e2:0,0x502f:0x12}
            m.update({0x41e3+i:(0 if zero and i==observed else 0x30+i) for i in range(8)})
            c=CPU();buf=(C.c_uint8*len(code[bank])).from_buffer_copy(code[bank]);c.code=buf;c.code_size=len(buf)
            for k,v in d.items():c.put(k,v)
            bus=dict(m);trace=[]
            @R
            def rd(_,a,out):
                nonlocal reads
                if a not in bus:return 1
                out[0]=bus[a];reads+=1;trace.append(('R',a));return 0
            @W
            def wr(_,a,v):
                nonlocal writes
                if a not in bus:return 1
                bus[a]=v;writes+=1;trace.append(('W',(a,v)));return 0
            c.xread=rd;c.xwrite=wr
            v=VM(code[bank],m,d,{i:(d.get(0x20+i//8,0)>>(i%8))&1 for i in range(128)})
            vt=[];v.reads=TraceList('R',vt);v.writes=TraceList('W',vt)
            def turn(entry):
                nonlocal steps
                trace.clear();vt.clear();c.pc=entry;assert c.get(0x81)==0x6f;c.push_pc(0xffff)
                for _ in range(300):
                    if c.pc==0xffff:break
                    rc=ref.w2_step(C.byref(c));assert rc==0,(hex(c.pc),rc,hex(c.dp));steps+=1
                else:raise AssertionError('budget')
                assert c.get(0x81)==0x6f and v.run(entry)[0]=='ret' and not v.ret and not v.stack
                assert trace==vt and bus==v.x
                for a in (0x40,0x43,0x42,0x5c,0x5d):assert c.get(a)==v.get(a)
            # Independent explicit ordered bus oracle, not inferred from output.
            idx=owner if wrong_oracle else observed;slot=0x41e3+idx
            expected=[('R',0x4b0c),('W',(0x4b0c,0xa4)),('R',0x4b12),('R',0x4b13),('W',(0x780a,0x34)),('W',(0x780b,0x12)),('R',0x781b)]
            if not tagflag:expected += [('R',0x781b),('W',(0x7806,0x1b))]
            expected += [('R',0x780d),('W',(0x78e0,0x80)),('R',slot),('W',(slot,(m[slot]-1)&255)),('R',0x780c)]
            if portflag:expected += [('W',(0x78e1,0x80))]
            expected += [('W',(a,b)) for a,b in [(0x780c,0),(0x780d,255),(0x780e,255),(0x780f,255),(0x7808,31)]]
            turn(0xa5cd);assert trace==expected,('retirement oracle',owner,observed)
            assert c.get(0x5c)==0xb9 and c.get(0x5d)==0x74
            assert bus[0x4b16]==bus[0x1486]==2 and c.get(0x42)==1
            assert all(bus[0x41e3+i]==((m[0x41e3+i]-1)&255 if i==observed else m[0x41e3+i]) for i in range(8))
            inc('retirement_sessions');inc('matching_index' if owner==observed else 'different_index')
            if zero:assert bus[0x41e3+observed]==255;inc('zero_counter_wrap')
            # Continue the same CPU into B974; explicit mode/readiness fixtures,
            # not a model of status transmission. No manual IRAM owner replacement.
            mode=tagflag;skip=portflag;pending=zero
            c.put(0x20,mode|(skip<<2));v.put(0x20,c.get(0x20));v.setbit(0,mode);v.setbit(2,skip)
            ready_addr=0x50e5 if mode else 0x006b;ready_value=1 if mode else 128
            bus[ready_addr]=v.x[ready_addr]=0
            turn(0xb974);assert trace==[('R',ready_addr)] and c.get(0x5c)==0xb9 and c.get(0x5d)==0x74;inc('not_ready_returns')
            bus[ready_addr]=v.x[ready_addr]=ready_value;bus[0x78e0]=v.x[0x78e0]=pending
            expected=[('R',ready_addr),('W',(0x3fcf,255)),('W',(0x4b0d,0)),('W',(0x4b0e,255)),('R',0x78e0)]
            if not skip:expected += [('R',0x50e2)] if mode else [('W',(0x008b,0)),('W',(0x008b,0))]
            turn(0xb974);assert trace==expected and c.get(0x5c)==0x55 and c.get(0x5d)==0x1c
            assert c.get(0x24)&0x79==pending and v.bit(0x20)==pending
            assert c.get(0x40)==owner and c.get(0x43)==owner^1 and c.get(0x42)==1 and bus[0x4b16]==bus[0x1486]==2
            inc('ready_returns');inc('ready_skip_drain' if skip else 'ready_mode1_drain_clear' if mode else 'ready_mode0_double_clear')
    return {'baseline_sha256':BASE,'cases':counts,'lift_steps':steps,'reads':reads,'writes':writes,'hardware_validated':False,'release_approved':False,'scope':'post-IU original A5CD/B69E and two B974 turns, strict XDATA and independent ordered oracle, archived lift/opcode VM; explicit synthetic register readbacks, no real USB delivery, IRQ, stale generation or candidate patch'}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('backup',type=pathlib.Path);p.add_argument('root',type=pathlib.Path);p.add_argument('--wrong-owner-oracle',action='store_true');a=p.parse_args();print(json.dumps(run(a.backup,a.root,a.wrong_owner_oracle),indent=2,sort_keys=True))
