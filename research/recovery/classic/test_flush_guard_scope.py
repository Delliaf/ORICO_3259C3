#!/usr/bin/env python3
"""Local detached-hook scope and register/stack checks; no device access."""
import argparse, ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile, zipfile
from flush_guard_prototype import overlay
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
def run(backup,root):
    with zipfile.ZipFile(backup) as z:raw=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))]
    assert len(raw)==2 and raw[0]==raw[1] and hashlib.sha256(raw[0]).hexdigest()==BASE
    code=[raw[0][i:i+0xdf65] for i in (0x10000,0x30000)];assert code[0]==code[1]
    lift=root/'phase15/out/w2_lift_LOCAL.c';assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
    for sub in ('phase10','phase14'):sys.path.insert(0,str(root/sub))
    from vm_w1 import VM
    from test_lift import CPU,R,W
    counts={};steps=reads=writes=peak=0
    def inc(k):counts[k]=counts.get(k,0)+1
    with tempfile.TemporaryDirectory() as td:
        trial=pathlib.Path(td)/'trial.c';lib=pathlib.Path(td)/'trial.so';patched,n,labels=overlay(root,code[0],lift,trial)
        subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(trial),'-o',str(lib)],check=True)
        ref=C.CDLL(str(lib));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
        buf=(C.c_uint8*len(patched)).from_buffer_copy(patched)
        def case(bank,rb,hook,op,variant):
            nonlocal steps,reads,writes,peak
            d={0x81:0x6f,0xd0:rb*8|0x80,0xe0:0xa5,0x82:0x14,0x83:0x34,0x40:1,0x43:0,0x46:11,0x54:0xdd,0x55:0xa4,0x42:0,0x41:5,0x22:1,rb*8+7:0x9a}
            m={0x3513:0,0x35df:op,0x343c:1,0x3414:0x08,**{0x3488+i:0 for i in range(15)}};m[0x3488]=0x55;m[0x348a]=0x66
            if variant=='not_busy':d[0x22]=0
            if variant=='not_state':d[0x46]=4
            if variant=='not_fg_hi':d[0x54]=0xdf
            if variant=='not_fg_lo':d[0x55]=0x45
            if variant=='owner15':d[0x40]=15
            if variant=='owner255':d[0x40]=255
            if variant=='selector_changed':m[0x3513]=1
            if variant=='owner_match':m[0x343c]=0
            if variant=='prior1':d[0x42]=1;m[0x3489]=0x23
            if variant=='prior2':d[0x42]=2;m[0x3489]=0x23
            if variant=='prior_without_slot':d[0x42]=1
            if variant=='stale_slot':m[0x3489]=0x23
            if variant=='logical14':d[0x40]=14
            scope=bool(d[0x22]&1 and d[0x46]==11 and d[0x54]==0xdd and d[0x55]==0xa4 and d[0x40]<15 and m[0x3513]==d[0x43] and op in (0x35,0x91))
            fail=hook==0xb900 or (scope and m[0x343c]!=d[0x43]);latch=scope and fail and d[0x42]==0
            expected=dict(m);ed=dict(d);ed[0x6c]=0xcb if fail else 0xd8;ed[0x6d]=0xad if fail else 0x83
            if scope and fail and hook==0xb8e4:expected[0x3414]|=0x40
            if latch:expected[0x3488+d[0x40]]=0x26;ed[0x42]=1;ed[0x41]=3
            c=CPU();c.code=buf;c.code_size=len(patched)
            for k,v in d.items():c.put(k,v)
            before=bytes(c.iram);bus=dict(m);trace=[]
            @R
            def rd(_,a,out):
                nonlocal reads
                if a not in bus:return 1
                out[0]=bus[a];reads+=1;trace.append(('R',a));return 0
            @W
            def wr(_,a,v):
                nonlocal writes
                if a not in bus:return 1
                bus[a]=v;writes+=1;trace.append(('W',a,v));return 0
            c.xread=rd;c.xwrite=wr;c.pc=hook;c.push_pc(0xffff)
            for _ in range(200):
                if c.pc==0xffff:break
                assert ref.w2_step(C.byref(c))==0;steps+=1;peak=max(peak,c.get(0x81)-0x71)
            else:raise AssertionError('budget')
            assert c.get(0x81)==0x6f and c.get(0xd0)==d[0xd0] and c.get(0xe0)==d[0xe0] and c.dp==0x3414
            assert bus==expected
            for a in range(0x70):assert c.iram[a]==ed.get(a,before[a]),(a,variant)
            v=VM(patched,m,d,{0x10:d[0x22]&1});assert v.run(hook)[0]=='ret';assert v.x==expected and not v.stack and not v.ret
            for a in (0x40,0x41,0x42,0x43,0x46,0x54,0x55,0x6c,0x6d,0xe0,0x82,0x83,rb*8+7):assert v.get(a)==ed[a]
            assert [x[1] for x in trace if x[0]=='R']==v.reads and [(x[1],x[2]) for x in trace if x[0]=='W']==v.writes
            if not scope:
                orig=VM(code[bank],m,d,{0x10:d[0x22]&1});assert orig.run(hook)[0]=='ret' and orig.x==v.x and orig.get(0x6c)==v.get(0x6c) and orig.get(0x6d)==v.get(0x6d)
                inc('bypass_original_equivalent')
            elif latch:inc('scoped_latch')
            elif fail:inc('scoped_prior_preserved')
            else:inc('scoped_success')
            if variant=='selector_changed' and hook==0xb8e4:inc('known_selector_mismatch_bypass')
        for bank,rb,hook,op in itertools.product(range(2),range(4),(0xb8e4,0xb900),range(256)):case(bank,rb,hook,op,'base')
        for bank,rb,hook,op,variant in itertools.product(range(2),range(4),(0xb8e4,0xb900),(0x35,0x91),('not_busy','not_state','not_fg_hi','not_fg_lo','owner15','owner255','selector_changed','owner_match','prior1','prior2','prior_without_slot','stale_slot','logical14')):case(bank,rb,hook,op,variant)
    return {'baseline_sha256':BASE,'cases':counts,'total_cases':sum(v for k,v in counts.items() if not k.startswith('known_')),'lift_steps':steps,'reads':reads,'writes':writes,'max_additional_stack_bytes':peak,'scope':'local detached hooks, original tail comparison on bypass, opcode VM vs regenerated C lift, DPS0; no IRQ or placement proof','hardware_validated':False,'release_approved':False}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('backup',type=pathlib.Path);p.add_argument('root',type=pathlib.Path);a=p.parse_args();print(json.dumps(run(a.backup,a.root),indent=2,sort_keys=True))
