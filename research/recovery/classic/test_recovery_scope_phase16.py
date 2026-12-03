#!/usr/bin/env python3
"""Owner-local W05 recovery fragments using existing Phase16 W2 host lift.
Not ABI15, silicon, or execution of a newly packed candidate. Explicit boundaries
at unknown E8 and UART; no real SATA/USB completion or timer progression.
"""
import argparse, collections, ctypes as ct, hashlib, itertools, json, pathlib
import subprocess, sys, tempfile, zipfile

BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
ZIP='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
PHASE16='1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998'
FILES={'phase15/out/w2_lift_LOCAL.c':'449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463',
       'phase14/w1_cpu.h':'658e1a8059d9a7d5f606248d734b44b5dcd719d5da7b54a36e37176d7e87aba2',
       'phase15/w2_cpu.h':'1e4930d18b25b744143d3e84ba2f3fe4d2bcc65aabd3e416227ad300e9186e55',
       'phase10/vm_w1.py':'814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'}

def sha(b): return hashlib.sha256(b).hexdigest()

def main(root,baseline,phase16):
    assert sha(baseline.read_bytes())==ZIP and sha(phase16.read_bytes())==PHASE16
    with zipfile.ZipFile(phase16) as z:
        for f,h in FILES.items():
            b=z.read(f);assert sha(b)==h
            p=root/f;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
        for f in ('phase14/test_lift.py','phase2/audit.py'):
            p=root/f;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(z.read(f))
    for sub in ('phase2','phase10','phase14'):sys.path.insert(0,str(root/sub))
    from audit import load
    from test_lift import CPU,R,W,TraceList
    from vm_w1 import VM
    raw=load(baseline);assert sha(raw)==BASE and len(raw)==524288
    code=[raw[off:off+0xdf65] for off in (0x10000,0x30000)]
    assert code[0]==code[1]
    cb=[(ct.c_uint8*len(b)).from_buffer_copy(b) for b in code]
    lib=root/'w2-lift.so'
    subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-pedantic','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(root/'phase15/out/w2_lift_LOCAL.c'),'-o',str(lib)],check=True)
    dll=ct.CDLL(str(lib));dll.w2_step.argtypes=[ct.POINTER(CPU)];dll.w2_step.restype=ct.c_int
    counts=collections.Counter();steps=0;ti=0
    # Only explicitly initialized/readable fixture registers may be read.
    # Writes are recorded and asserted against expected state/trace below.
    class F:
        def __init__(self,b,rb,x=None):
            self.bank=b;self.x=dict(x or {});self.trace=[];self.tx=[];self.bad=[]
            c=self.c=CPU();c.code=cb[b];c.code_size=len(code[b]);c.put(0x81,0x6f);c.put(0xd0,rb*8)
            c.put(0x68,0xdf);c.put(0x69,0x58)
            @R
            def rd(_,a,p):
                if a not in self.x:self.bad.append(a);return -1
                self.trace.append(('R',a));p[0]=self.x[a];return 0
            @W
            def wr(_,a,v):self.trace.append(('W',(a,v)));self.x[a]=v;return 0
            self.rd=rd;self.wr=wr;c.xread=rd;c.xwrite=wr
        def bit(self,k):return (self.c.get(0x20+k//8)>>(k%8))&1
        def setbit(self,k,v):
            a=0x20+k//8;m=1<<(k%8);self.c.put(a,(self.c.get(a)&~m)|(m if v else 0))
        def cb(self):return self.c.get(0x6c)*256+self.c.get(0x6d)
        def setcb(self,v):self.c.put(0x6c,v>>8);self.c.put(0x6d,v&255)
        def run(self,pc,stop=0xeff0,uart=False,dispatch=False):
            nonlocal steps,ti
            c=self.c;sp=c.get(0x81);c.pc=pc
            if not dispatch:c.push_pc(0xeff0)
            for _ in range(3000):
                if c.pc==stop:
                    if stop==0xeff0:assert c.get(0x81)==sp
                    if dispatch and stop in (0x7ced,0x6a93):assert c.get(0x81)==sp
                    return
                assert c.pc not in (0xd4c0,0xd72f,0xdc55),('unexpected E8 boundary',hex(c.pc))
                if c.pc==0xdcd9:
                    assert uart,'unexpected UART';c.put(0x98,2);ti+=1
                if c.pc==0xdce1:self.tx.append(c.iram[(c.get(0xd0)&0x18)+7])
                rc=dll.w2_step(ct.byref(c));steps+=1
                assert rc==0,(hex(pc),hex(c.pc),rc,self.bad)
            raise AssertionError(('budget',hex(pc),hex(c.pc)))
        def turn(self,uart=False):self.run(0x7cc0,0x7ced,uart,True)
        def stack(self):return tuple(self.x[0x3424+i] for i in range(6))
    def vm_compare(f,entry,x,d=None,stop=None,check=()):
        v=VM(code[f.bank],x,d or {});tr=[];v.reads=TraceList('R',tr);v.writes=TraceList('W',tr)
        assert v.run(entry,stop=stop)[0]==('stop' if stop is not None else 'ret')
        assert tr==f.trace and all(v.get(k)==f.c.get(k) for k in check)
        counts['independent_opcode_vm_comparisons']+=1
    modes=(0,1,2,14,0x7f)
    for b,rb,key in itertools.product(range(2),range(4),(0x83,0x84,2,0x85,0x183)):
        x={0x349d:key>>8,0x349e:key&255,0x3417:0x81,0x34a0:0xa5}
        x.update({a:0x30+i for i,a in enumerate((0x342c,0x342d,0x3430,0x3431,0x3432,0x3434,0x3435,0x3436))})
        x.update({0x34f8+i:0x55 for i in range(8)})
        f=F(b,rb,x);f.run(0x9689);vm_compare(f,0x9689,x,{0xd0:rb*8},check=(0x6c,0x6d))
        assert f.cb()==0xd883
        assert [f.x[0x34f8+i] for i in range(8)]==([0x30+i for i in range(8)] if key in (0x83,0x84) else [0x55]*8)
        assert f.x[0x34a0]==(0x30 if key==2 else 0xa5) and f.x[0x3417]==(0x81 if key in (2,0x83,0x84) else 0xa1)
        counts['mode_reply_cases']+=1
    for b,rb,mode,old in itertools.product(range(2),range(4),modes,(0,14)):
        x={0x34f8:mode};d={0xd0:rb*8,0x47:old}
        # AEA8 is not a classified Phase15 lift entry. Use original opcode VM
        # for this subtest; stop at UART and separately stub only that logger.
        v=VM(code[b],x,d);assert v.run(0xaea8,stop=0xdcd9)==('stop',0xdcd9)
        assert v.get(0x47)==old;counts['strict_uart_entries']+=1
        v=VM(code[b],x,d);assert v.run(0xaea8,stub=(0xdcd9,))[0]=='ret'
        assert v.get(0x47)==(mode if mode in (0,1,2,14) else old) and v.get(0x6c)==0xd8 and v.get(0x6d)==0x83
        assert [r for _,t,r in v.calls if t==0xdcd9]==[{0:0x30,1:0x31,2:0x32,14:0x6d}.get(mode,0x78)]
        counts['mode_decode_opcode_vm_cases']+=1
    for b,rb,link,typ,n in itertools.product(range(2),range(4),(0,2),(2,3),(1,2,3)):
        f=F(b,rb,{0x7cff:link,0x34a0:typ,0x3450:n});f.c.put(0x47,1);f.run(0xbc88,uart=True)
        force=link==2 and typ==3 and n>1
        assert f.c.get(0x47)==(14 if force else 1) and f.cb()==0x4b5d
        counts['mode_override_cases']+=1;counts['mode_override_taken']+=force
    for b,rb,n,mapping in itertools.product(range(2),range(4),(0,1,2,3),((0,1,2),(7,0,1))):
        f=F(b,rb,{0x3450:n,**{0x3510+i:v for i,v in enumerate(mapping)}})
        f.run(0x4c42,0x4c67);assert f.c.get(0x44)==n and tuple(f.c.get(0x4a+i) for i in range(3))==mapping
        counts['mapping_prefix_cases']+=1
    old_stack=(0xd3,0x8b,0xd3,0x75,0xd3,0x49)
    for b,rb,mode,ctx,n in itertools.product(range(2),range(4),(0,14),(0,1,2,14,15,16,255),(0,2)):
        x={0x3513:0x5a,0x7e11:0,0x6922:0x81,0x632f:0x44,0x3417:0x80,
           0x3488:0x55,0x3489:0x26,0x3feb:2,**{0x3424+i:v for i,v in enumerate(old_stack)}}
        f=F(b,rb,x);c=f.c;c.put(0x47,mode);c.put(0x44,n);c.put(0x45,3)
        for i in range(15):c.put(0x4a+i,(i*7)&255)
        c.put(rb*8+7,ctx);f.run(0xb18f)
        group=ctx==16 or mode!=14;valid=group or ctx<15;kind=16 if group else 0 if valid else 255
        chosen=0 if group else (ctx*7)&255 if valid else 0x5a
        assert f.x[0x3513]==chosen and f.x[0x3514]==kind and f.cb()==0xdb3a and f.bit(0x10) and f.bit(0x7e)
        assert f.stack()==old_stack and c.get(0x45)==3
        f.turn();assert f.x[0x7e11]==2 and f.cb()==0xdb47
        f.turn();assert f.cb()==0xdb47 and f.stack()==old_stack
        f.x[0x7e11]=0;f.turn();assert f.cb()==0xaa9e
        f.turn(uart=True);counts['selection_dispatch_cases']+=1
        if not valid or (group and not n):
            assert f.cb()==(0xcbad if not valid else 0xd19b) and f.stack()==old_stack
            counts['invalid_or_empty_group_cases']+=1;continue
        assert f.cb()==0xc1a3 and f.x[0x3513]==(chosen+1)&255 and f.stack()==old_stack
        t=len(f.trace);f.turn();assert f.cb()==0xd31d and f.x[0x349f]==chosen and f.x[0x349d]==0 and f.x[0x349e]==2
        assert f.stack()==(0xc2,0xfe,0,0,0,0) and c.get(0x45)==1
        assert f.x[0x342c]==1 and all(f.x[a]==0 for a in range(0x342d,0x343e))
        expected=[(0x349f,chosen),(0x349d,0),(0x349e,2)]+[(a,0) for a in range(0x342c,0x343e)]+[(0x342c,1)]+[(a,0) for a in range(0x3424,0x342a)]+[(0x3428,0),(0x3429,0),(0x3426,0),(0x3427,0),(0x3424,0xc2),(0x3425,0xfe)]
        assert [v for k,v in f.trace[t:] if k=='W']==expected
        assert f.x[0x3488]==0x55 and f.x[0x3489]==0x26 and f.x[0x3feb]==2
        counts['group_stack_replaced' if group else 'selected_stack_replaced']+=1
        f.run(0x7cc0,0xd4c0,dispatch=True);assert f.x[0x342e]==0xe8 and f.x[0x3433]==chosen
        counts['strict_e8_entries']+=1
    # Actual READ/WRITE reject -> B085 -> B18F; retain the same CPU into
    # the 7CC0 recovery dispatcher. Status and bus readiness are explicit.
    for b,rb,mode,ctx,active in itertools.product(range(2),range(4),(0,14),(0,1),(0,1)):
        x={0x7098:1,0x7096:0x41,0x7097:0x40,0x6387:active,0x7019:0xe9,
           0x5050:0,0x5051:0,0x5054:0,0x5056:0x91,0x8a:0,0x7a:0,0x6920:0,
           0x632c:0,0x632f:0x44,0x6922:0x81,0x3513:0x5a,0x7e11:0,
           0x3417:0x80,0x3488:0,0x3489:0,0x348a:0x55,0x3feb:2,
           **{0x3424+i:v for i,v in enumerate(old_stack)}}
        f=F(b,rb,x);c=f.c;c.put(0x40,ctx);c.put(0x47,mode);c.put(0x44,2);c.put(0x45,3)
        c.put(0x4a,7);c.put(0x4b,0);c.put(0x58,0xdf);c.put(0x59,0x58)
        c.put(0x5c,0xab);c.put(0x5d,0xd3);f.setcb(0xdf5d);f.setbit(0x0f,1);f.setbit(0x7b,1)
        f.run(0x6a76,0x6a93,dispatch=True)
        assert (c.get(0x5c),c.get(0x5d))==(0xa5,0x8d) and f.x[0x3488+ctx]==0x23 and c.get(0x42)==1
        assert f.x[0x348a]==0x55 and f.x[0x3feb]==2 and f.stack()==old_stack
        counts['rw_reject_cases']+=1
        if not active:
            assert f.cb()==0xdf5d and not f.bit(0x10);counts['rw_idle_no_recovery_cases']+=1;continue
        chosen=0 if mode==0 else (7,0)[ctx]
        assert f.cb()==0xdb3a and f.x[0x3514]==(16 if mode==0 else 0) and f.x[0x3513]==chosen
        f.turn();f.x[0x7e11]=0;f.turn();f.turn(uart=True);f.turn()
        assert f.cb()==0xd31d and f.x[0x349f]==chosen and f.stack()==(0xc2,0xfe,0,0,0,0)
        assert f.x[0x348a]==0x55 and f.x[0x3feb]==2 and f.x[0x3488+ctx]==0x23
        counts['rw_group_stack_replaced' if mode==0 else 'rw_selected_stack_replaced']+=1
    for b,rb,ready,timer in itertools.product(range(2),range(4),(0,1),(0,5)):
        x={0x7098:ready,0x7e2d:timer,0x3416:0x80,0x6922:0xff,**{0x3424+i:v for i,v in enumerate(old_stack)}}
        f=F(b,rb,x);f.setcb(0xb539);f.c.put(0x45,3);f.setbit(0x10,1);f.setbit(0x7e,1)
        if ready:
            f.run(0x7cc0,0xd4c0,dispatch=True);counts['response_e8_entries']+=1;continue
        f.turn();assert f.cb()==(0xb539 if timer else 0xcbad) and f.x[0x3416]==(0x80 if timer else 0x90)
        if not timer:
            f.turn(uart=True);assert not f.bit(0x10) and not f.bit(0x7e) and f.c.get(0x34)==4 and f.cb()==0xdf5d
            assert f.stack()==old_stack and f.c.get(0x45)==3;counts['timeout_common_abort_cases']+=1
        else:counts['response_wait_cases']+=1
    # Separate local entry AFTER response snapshot; no fabricated E8 continuation.
    for b,rb,status in itertools.product(range(2),range(4),(0x40,0x41,0x80,0)):
        f=F(b,rb,{0x343a:status,0x3416:0x80});f.run(0xb543,uart=True)
        accepted=(status&0xe1)==0x40
        assert f.cb()==(0xd883 if accepted else 0xcbad) and f.x[0x3416]==(0x80 if accepted else 0xa0)
        counts['separate_status_gate_cases']+=1;counts['status_rejected']+=not accepted
    for b,rb,kind in itertools.product(range(2),range(4),(0,16)):
        f=F(b,rb,{0x7e11:0,0x3514:kind,**{0x3424+i:v for i,v in enumerate(old_stack)}})
        f.c.put(0x45,3);f.setbit(0x7e,1);f.run(0xa3e2,uart=True)
        tail=0xaa9e if kind==16 else 0xd19b
        assert f.cb()==0xc4ce and f.c.get(0x45)==2 and f.stack()==(0xdb,0x61,tail>>8,tail&255,0,0)
        counts['second_stack_reset_cases']+=1
    return {'baseline_sha256':BASE,'phase16_sha256':PHASE16,'counts':dict(counts),'lift_steps':steps,'explicit_uart_ready_observations':ti,'hardware_validated':False,'abi15_qualified':False,'candidate_replayed':False}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('baseline',type=pathlib.Path);p.add_argument('phase16',type=pathlib.Path);a=p.parse_args()
    with tempfile.TemporaryDirectory(prefix='w05-recovery-') as td:print(json.dumps(main(pathlib.Path(td),a.baseline,a.phase16),sort_keys=True,indent=2))
