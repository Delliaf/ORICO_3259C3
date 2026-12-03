#!/usr/bin/env python3
"""W1 completion continuations from real service ingress and ring dispatch.
Flat logical register observations, not silicon DMA/IRQ; actual CODE, no callback stubs.
C oracle models task turns independently; terminal responses use explicit synthetic integrity bytes.
"""
import argparse,ctypes as C,hashlib,json,subprocess,tempfile
from pathlib import Path
from itertools import product
from audit import load
from window1_codec import transform,verify_inner
import vm_w1
from raid_ingress22_test import ADAPTER
BASE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
ZIP="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
# Upgrade the existing bounded VM to a single real IRAM stack for LCALL,
# PUSH, POP and RET. The inline switch executes its original POP/JMP.
src=Path(vm_w1.__file__).read_bytes()
assert hashlib.sha256(src).hexdigest()=="814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e"
s=src.decode()
def change(old,new):
    global s
    assert s.count(old)==1,old
    s=s.replace(old,new)
change("at=p\n","at=p\n            self.pcs.append(at)\n")
change("elif op==0xc0:self.stack.append(self.get(b()))","elif op==0xc0:self.push(self.get(b()))")
change("elif op==0xd0:self.put(b(),self.stack.pop())","elif op==0xd0:self.put(b(),self.pop())")
change("if t not in stub:self.ret.append(p);p=t","if t not in stub:self.push(p&255);self.push(p>>8);p=t")
change("if not self.ret:return ('ret',at)\n                p=self.ret.pop()","if self.get(0x81)==self.entry_sp:return ('ret',at)\n                p=self.pop()*256+self.pop()")
change("elif op==0x02:p=word()","elif op==0x73:p=(self.dp+self.a)&65535\n            elif op==0x02:p=word()")
change("elif op==0x54:self.a &= b()","elif op==0x54:self.a &= b()\n            elif op==0x55:self.a &= self.get(b())\n            elif op==0x95:v=self.a-self.get(b())-self.c;self.a=v;self.c=int(v<0)\n            elif op==0x42:a=b();self.put(a,self.get(a)|self.a)\n            elif op==0xc5:a=b();v=self.get(a);self.put(a,self.a);self.a=v")
ns={};exec(compile(s,"<stack-fragment-vm>","exec"),ns)
class Machine(ns["VM"]):
    def __init__(self,*args,**kw):
        super().__init__(*args,**kw);self.pcs=[];self.entry_sp=self.get(0x81);self.peak=self.entry_sp;self.stream=[];self.stream_reads=[]
    def get(self,a):
        if a==0xfb and self.stream:
            v=self.stream.pop(0);self.stream_reads.append(v);return v
        return super().get(a)
    def push(self,v):
        sp=self.get(0x81)+1;assert sp<128
        self.put(0x81,sp);self.put(sp,v);self.peak=max(self.peak,sp)
    def pop(self):
        sp=self.get(0x81);assert sp>self.entry_sp
        v=self.get(sp);self.put(0x81,sp-1);return v
    def word(self,a):return self.x.get(a,0)*256+self.x.get(a+1,0)
    def pair(self,a):return self.get(a)*256+self.get(a+1)
    def ring(self):
        start=self.pair(0x2c);out=[];p=start
        while p not in out:
            assert p in (0xe7d9,0xe792,0xec20,0xea91)
            out.append(p);p=self.word(p+4)
        assert p==start
        assert all(self.word(n+2)==out[i-1] for i,n in enumerate(out))
        return out
    def turn(self,stop=None):
        # The real 93C3 self-return frame is pushed by original instructions.
        prev=self.ring();node=prev[-1];cb=self.word(node)
        self.pcs=[];self.writes=[];self.reads=[]
        # stop at loop after the RET, using original first instruction once.
        # run() has one entry address and a single stop; the dispatcher first
        # instruction is MOV DPTR,#93C3, so execute it explicitly via a
        # one-instruction original-code breakpoint (not a synthetic frame).
        assert self.run(0x93c3,stop=0x93c6)==("stop",0x93c6)
        result=self.run(0x93c6,stop=stop if stop is not None else 0x93c3)
        assert cb in self.pcs and self.pair(0x2c) in self.ring()
        if stop is None:
            assert result==("stop",0x93c3),result
            assert self.get(0x81)==self.entry_sp
        else:assert result==("stop",stop),result
        return node,cb
def main():
    p=argparse.ArgumentParser();p.add_argument("baseline",type=Path);p.add_argument("output",type=Path);a=p.parse_args()
    assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(a.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    enc=raw[0x1000:0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3];c=transform(enc)
    assert verify_inner(c) and transform(c)==enc;c=c[:-4]
    with tempfile.TemporaryDirectory() as td:
        td=Path(td);so=td/"ref.so";adapter=td/"adapter.c";adapter.write_text(ADAPTER)
        root=Path(__file__).resolve().parent
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC","-I",str(root),str(root/"jm_completion23.c"),str(adapter),"-o",str(so)],check=True)
        lib=C.CDLL(str(so));u8=C.c_uint8;u16=C.c_uint16
        for f in (lib.jm_fd_completion_turn,lib.jm_f7_completion_turn):f.argtypes=[];f.restype=None
        xm=(u8*65536).in_dll(lib,"xm");direct=(u8*256).in_dll(lib,"direct")
        wa=(u16*2048).in_dll(lib,"wa");wv=(u8*2048).in_dll(lib,"wv");wn=C.c_uint.in_dll(lib,"wn")
        counts={"cases":0,"task_turns":0,"loop_turns":0,"instructions":0,"ordered_writes":0,"success":0,"failure":0,"waiting":0,"alternate":0,"guard_wait":0,"fd_busy_wait":0,"fd_countdown":0,"responses":0,"idle_unlinks":0,"response_instructions":0,"peak_stack_delta":0,"early_failure":0}
        def turn(v,stop=None):
            n,cb=v.turn(stop);counts["loop_turns"]+=1;counts["instructions"]+=len(v.pcs)-2
            return n,cb
        def task(v,f7):
            C.memset(xm,0,65536);C.memset(direct,0,256);wn.value=0
            for k,val in v.x.items():xm[k]=val
            for k,val in v.d.items():direct[k]=val
            # Task turn must be the next actual node. Compare all logical writes
            # and relevant selector/token/command latches, not scratch ABI.
            (lib.jm_f7_completion_turn if f7 else lib.jm_fd_completion_turn)()
            assert turn(v)==((0xea91,0xa747) if f7 else (0xec20,0xa4f5))
            assert v.writes==[(wa[i],wv[i]) for i in range(wn.value)],(v.pcs,v.writes,[(wa[i],wv[i]) for i in range(wn.value)])
            for k in ((0x9a,0x9b,0x54,0x55,0xb1) if f7 else (0x96,0x41,0x42,0xda,0xdb)):
                assert v.get(k)==direct[k],(hex(k),v.get(k),direct[k])
            counts["task_turns"]+=1;counts["ordered_writes"]+=wn.value
        def fixture(f7,base,ctx,mode):
            x={base+9:3 if f7 else 2,base+10:3,base+11:0xa5,base+12:ctx,base+13:mode,base+31:0x50,
               0xe799:int(base==0xd400),0xe798:int(base==0xd200),0xfd11:1,0xf75b:1,0xe7e4:1,0xf704:1,0xf705:ctx}
            x.update({base+i:(i*17+ctx)&255 for i in range(0x12,0x1d)})
            v=Machine(c,x=x,d={0x81:0x5f,0xa8:0x85,0xb9:1})
            for entry,stop in ((0xa5d4,None),(0xacd0,None),(0x94d6,0x94e0),(0x6c49,0x6c53),(0xa87e,None)):
                res=v.run(entry,stop=stop);assert res[0]==("stop" if stop else "ret"),res
                assert v.get(0x81)==v.entry_sp
            assert v.ring()==[0xe7d9,0xe792]
            return v
        def start(v,f7):
            expected=(0xa51c,0x6f4b,0x73f4) if f7 else (0xa340,0x74dc,0x76a6)
            for i,w in enumerate(expected):
                assert turn(v)==(0xe792,0xabf1)
                assert v.pair(0x14)==w
                if i<2:assert turn(v)==(0xe7d9,0xada0)
            assert v.ring()==[0xe792,0xea91 if f7 else 0xec20,0xe7d9] or v.ring()==[0xe792,0xe7d9,0xea91 if f7 else 0xec20]
            # insertion after service cursor, scheduler walks predecessor.
            assert turn(v)==(0xe7d9,0xada0)
        def between(v):
            assert turn(v)==(0xe792,0xabf1)
            assert turn(v)==(0xe7d9,0xada0)
        def finish(v,base,f7,kind,stop):
            # Real readback body and shared finalizer with EXPLICIT synthetic
            # integrity stream bytes, not a computed CRC or transport claim.
            status=4 if kind=="failure" else 0
            before=bytes(v.x.get(base+i,0) for i in range(512))
            expected=bytearray(before)
            if kind=="success":
                src=0xf760 if f7 else 0xfd20
                v.x[src+1]=0x50
                for i in range(4,13):v.x[src+i]=(i*29+base//256)&255
                final=0xbb if f7 else 0xab;v.d[final]=0x50
                expected[0x11]=v.x[src+1]
                expected[0x14:0x1d]=bytes(v.x[src+i] for i in range(4,13))
                expected[0x1f]=v.d[final];expected[11]=0
                v.pcs=[]
                assert v.run(stop,stop=0x8272)==("stop",0x8272)
                counts["response_instructions"]+=len(v.pcs)-1
                assert bytes(v.x.get(base+i,0) for i in range(512))==expected
            assert v.x[base+11]==status and len(v.ring())==2
            assert v.x[0xeb36 if f7 else 0xec84]==0
            for i in range(10):v.x[0xe788+i]=(i*23+base//256)&255
            v.x[0xe79a]=0x35;v.x[0xe79b]=0xa6
            expected[496:508]=bytes(v.x[0xe788+i] for i in range(10))+bytes((0xa6,0x35))
            v.stream=[0x12,0x34,0x56,0x78];v.stream_reads=[];expected[508:]=bytes(v.stream)
            v.pcs=[]
            assert v.run(0x8272,stop=0x93c3)==("stop",0x93c3)
            counts["response_instructions"]+=len(v.pcs)-1
            assert v.stream_reads==[0x12,0x34,0x56,0x78] and not v.stream
            assert bytes(v.x.get(base+i,0) for i in range(512))==expected
            assert v.x[0xe787]==0 and v.x.get(0xe798,0)==v.x.get(0xe799,0)==0
            assert v.pair(0x14)==0x99a2 and v.get(0x81)==v.entry_sp
            counts["responses"]+=1
            for _ in range(3):
                if v.ring()==[0xe7d9]:break
                turn(v)
            assert v.ring()==[0xe7d9] and v.x[0xe79c]==0
            counts["idle_unlinks"]+=1
            counts["peak_stack_delta"]=max(counts["peak_stack_delta"],v.peak-v.entry_sp)
        for f7,base,ctx,kind,delay,guard in product((False,True),(0xd200,0xd400),range(3),("success","failure","waiting"),(0,1),(0,1)):
            v=fixture(f7,base,ctx,1)
            if guard:
                v.x[0xea5b]=1;assert turn(v)==(0xe792,0xabf1)
                assert v.pair(0x14)==0x99a2 and v.x[base+11]==0xa5
                assert turn(v)==(0xe7d9,0xada0);v.x[0xea5b]=0;counts["guard_wait"]+=1
            start(v,f7)
            off=0x54 if f7 else 0x41
            task(v,f7);assert v.pair(off)==(0xa7aa if f7 else 0x83b0)
            if not f7:
                between(v)
                if delay:
                    v.d[0xe1]=1;task(v,f7);assert v.pair(off)==0x83b0
                    counts["fd_busy_wait"]+=1;between(v);v.d[0xe1]=0
                v.x[0xf9e0]=1;task(v,f7);assert v.pair(off)==0xa430
            between(v)
            if delay or kind=="waiting":
                v.x[0xf7cb if f7 else 0xfdcb]=1
                task(v,f7);assert v.pair(off)==(0xa7aa if f7 else 0xa430)
                between(v)
            if kind=="waiting":
                assert v.x[base+11]==0xa5 and len(v.ring())==3
                counts["waiting"]+=1
            else:
                v.x[0xf7cb if f7 else 0xfdcb]=0
                v.x[0xf7c3 if f7 else 0xfdc3]=int(kind=="success")
                task(v,f7)
                want=(0xada8 if f7 else 0xadab) if kind=="success" else (0xada9 if f7 else 0xad99)
                assert v.pair(off)==want
                stop=(0x7431 if f7 else 0x76d4) if kind=="success" else 0x8272
                assert turn(v,stop)==(0xe792,0xabf1)
                if kind=="failure":
                    assert v.x[base+11]==4 and len(v.ring())==2
                    assert v.x[0xeb36 if f7 else 0xec84]==0
                else:assert v.x[base+11]==0xa5 and len(v.ring())==3
                finish(v,base,f7,kind,stop)
                counts[kind]+=1
            counts["cases"]+=1
        # All non-transfer initial modes except 3 (DMA setup) reach their
        # first alternate callback via actual scheduler. Do not execute it.
        for f7,base,ctx,mode in product((False,True),(0xd200,0xd400),range(3),(0,2,4,5,6,7,8,255)):
            v=fixture(f7,base,ctx,mode);start(v,f7);task(v,f7)
            if not f7:between(v);v.x[0xf9e0]=1;task(v,f7)
            assert v.pair(0x54 if f7 else 0x41) not in (0x89c3,0xabe1,0x83b0)
            counts["alternate"]+=1;counts["cases"]+=1
        # Early failure conditions may override a just-registered pending
        # callback. The terminal service must actually unlink the task.
        for f7,base,ctx,flag in product((False,True),(0xd200,0xd400),range(3),range(3)):
            if f7 and flag:continue
            v=fixture(f7,base,ctx,1);start(v,f7)
            if f7:v.x[0xeaab]=1
            elif flag==0:v.x[0xfd11]=0
            elif flag==1:v.x[0xfdfe]=1
            else:v.x[0xfd38]=1
            task(v,f7);assert v.pair(0x54 if f7 else 0x41)==(0xada9 if f7 else 0xad99)
            assert turn(v,0x8272)==(0xe792,0xabf1) and v.x[base+11]==4
            finish(v,base,f7,"failure",0x8272)
            counts["cases"]+=1;counts["failure"]+=1;counts["early_failure"]+=1
        # FD countdown path with real F9E1 readiness, including zero->failure.
        for base,ctx in product((0xd200,0xd400),range(3)):
            v=fixture(False,base,ctx,1);start(v,False);task(v,False);between(v)
            # EC0F=F0 originates from ABE1. Exercise all 240 decrements,
            # then zero is detected on the next real callback turn.
            v.x[0xf9e1]=1
            for n in range(240,-1,-1):
                assert v.x[0xec0f]==n;task(v,False);counts["fd_countdown"]+=1
                if n:between(v)
            assert v.pair(0x41)==0xad99
            assert turn(v,0x8272)==(0xe792,0xabf1) and v.x[base+11]==4
            finish(v,base,False,"failure",0x8272)
            counts["cases"]+=1;counts["failure"]+=1
        out={"baseline_sha256":BASE,**counts,"scope":"actual W1 packet selector, real ring and stack, original callbacks vs independent C task turns; flat external status inputs; terminal paths execute readback/cleanup/finalizer/idle unlink; external synthetic integrity stream, not physical CRC or completion"}
        a.output.write_text(json.dumps(out,sort_keys=True,indent=2)+"\n");print(json.dumps(out,sort_keys=True))
if __name__=="__main__":main()
