#!/usr/bin/env python3
"""Integrated original 03/04 and 03/06 ingress against target-oriented C.
Host adapter only; selector fixtures are explicit and not hardware models."""
import argparse,ctypes as C,hashlib,json,random,subprocess,tempfile
from pathlib import Path
from itertools import product
from audit import load
from window1_codec import transform,verify_inner
from info22_test import VM
BASE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
ZIP="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
u8=C.c_uint8;u16=C.c_uint16
ADAPTER=r"""
#include <stdint.h>
#include "jm_w1_raid_ingress.h"
uint8_t xm[65536],direct[256],slotdata[8][3],slotmap;
uint16_t wa[2048];uint8_t wv[2048];unsigned wn;
uint8_t jm_xread(uint16_t a){
    unsigned s=direct[0x9c];
    if(slotmap && s<8){
        if(a==0xf780)return slotdata[s][0];
        if(a==0xf786)return slotdata[s][1];
        if(a==0xf7a3)return slotdata[s][2];
    }
    return xm[a];
}
void jm_xwrite(uint16_t a,uint8_t v){xm[a]=v;wa[wn]=a;wv[wn++]=v;}
uint8_t jm_sread(uint8_t a){return direct[a];}
void jm_swrite(uint8_t a,uint8_t v){direct[a]=v;}
"""
class Aperture(VM):
    def __init__(self,*args,slots=None,**kw):
        super().__init__(*args,**kw)
        owner=self
        class X(dict):
            def get(self,k,default=None):
                if slots is not None and k in (0xf780,0xf786,0xf7a3) and owner.get(0x9c)<len(slots):
                    return slots[owner.get(0x9c)][(0xf780,0xf786,0xf7a3).index(k)]
                return super().get(k,default)
        self.x=X(self.x)
def main():
    ap=argparse.ArgumentParser();ap.add_argument("baseline",type=Path);ap.add_argument("output",type=Path);a=ap.parse_args()
    assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(a.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    enc=raw[0x1000:0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
    c=transform(enc);assert verify_inner(c) and transform(c)==enc;c=c[:-4]
    with tempfile.TemporaryDirectory() as td:
        td=Path(td);so=td/"test.so";adapter=td/"adapter.c";adapter.write_text(ADAPTER)
        src=Path(__file__).resolve().parent
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC","-I",str(src),str(src/"jm_w1_raid_ingress.c"),str(adapter),"-o",str(so)],check=True)
        lib=C.CDLL(str(so))
        for name,types in (("jm_w1_create_raid",[u16]*4+[u8]*2),("jm_w1_collect_raid_members",[u8]),("jm_w1_modify_raid",[u16,u16])):
            f=getattr(lib,name);f.argtypes=types;f.restype=u8
        xm=(u8*65536).in_dll(lib,"xm");direct=(u8*256).in_dll(lib,"direct")
        slotdata=((u8*3)*8).in_dll(lib,"slotdata");slotmap=u8.in_dll(lib,"slotmap")
        wa=(u16*2048).in_dll(lib,"wa");wv=(u8*2048).in_dll(lib,"wv");wn=C.c_uint.in_dll(lib,"wn")
        rng=random.Random(2274);counts={"create":0,"descriptor_calls":0,"collect":0,"modify":0,"transfer_setup":0,"enqueue":0}
        def init(x,d,slots=None):
            C.memset(xm,0,65536);C.memset(direct,0,256);wn.value=0
            for k,v in x.items():xm[k]=v
            for k,v in d.items():direct[k]=v
            slotmap.value=int(slots is not None)
            if slots is not None:
                for i,row in enumerate(slots):
                    for j,v in enumerate(row):slotdata[i][j]=v
        def compare(vm,key):
            want=[(wa[i],wv[i]) for i in range(wn.value)]
            if vm.writes!=want:
                j=next((i for i,(g,w) in enumerate(zip(vm.writes,want)) if g!=w),min(len(want),len(vm.writes)))
                raise AssertionError((key,j,vm.writes[max(0,j-2):j+5],want[max(0,j-2):j+5],len(vm.writes),len(want)))
            assert all(xm[k]==v for k,v in vm.x.items()),key
        root=0xe7d9;node=0xeae7
        def ring(x):
            x.update({root+2:root>>8,root+3:root&255,root+4:root>>8,root+5:root&255})
        def validate_enqueue(vm,callback):
            assert vm.get(0x56)*256+vm.get(0x57)==0x8311 and vm.get(0x14)*256+vm.get(0x15)==callback
            assert vm.get(0xa8)&128
            assert vm.x[root+2]*256+vm.x[root+3]==node and vm.x[root+4]*256+vm.x[root+5]==node
            assert vm.x[node+2]*256+vm.x[node+3]==root and vm.x[node+4]*256+vm.x[node+5]==root
            counts["enqueue"]+=1
        for base,m1,m2,cache,tailflag,busy in product((0xd200,0xd400),(0,1,0x15,0x3f),(0,1,5,7),(0,0x55,255),(0,1),(0,1)):
            x={base+i:rng.randrange(256) for i in range(512)}
            x[0xeb60]=busy;x[0xfc31]=rng.choice((0,8))
            for i in range(6):x[base+16+16*i]=int(bool(m1&(1<<i)))
            for i in range(3):
                off=base+0x150+32*i;x[off]=int(bool(m2&(1<<i)))
                x[off+4]=i;x[off+5]=rng.randrange(2);x[off+1]=rng.randrange(4)
            for i in range(8):x[0xec10+i]=int(bool(cache&(1<<i)))
            data=rng.choice((b"A\0B\0C\0D\0",b"A"*123,b"MODEL\0FIRST\0SECOND\0THIRD\0",b""))
            x.update({0xc800+i:v for i,v in enumerate(data.ljust(123,b'\0'))})
            x.update({0xc900+i:rng.randrange(256) for i in range(20)})
            ring(x);fill=rng.randrange(256)
            d={0x1a:base>>8,0x1b:0,0x2c:root>>8,0x2d:root&255,0x43:0xc8,0x44:0,0x46:0xc9,0x47:0,0x92:fill,0x80:tailflag*16}
            init(x,d);result=lib.jm_w1_create_raid(base,root,0xc800,0xc900,fill,tailflag)
            vm=VM(c,x=x,d=d)
            assert vm.run(0x4074,stop=0x8272 if result==1 else None,limit=100000)==(("stop",0x8272) if result==1 else ("ret",0x4378 if result==2 else 0x437c))
            compare(vm,("create",base,m1,m2,cache,tailflag,busy))
            if result==2:validate_enqueue(vm,0xa23f)
            counts["descriptor_calls"]+=sum(t==0x7857 for _,t,_ in vm.calls);counts["create"]+=1
        for ctx,n,pattern,lock,dc,mode in product(range(3),(0,1,4,6),(0,1,2,3),(0,1),(0,2),(0,2)):
            slots=[(int((j+pattern)%3==0),int((j+pattern)%2==0),int((j+pattern)%3==1)) for j in range(8)]
            x={0xf7df:n,0xf781:lock,0xf7dc:dc,0xf787:2,0xfda9:0x11,0xe78c:5}
            x.update({0xeab8+4*ctx+j:v for j,v in enumerate((255,255,255,255))})
            d={0x9b:ctx,0xb6:2,0xbe:4,0xc9:mode,0xfe:0,0xff:0}
            init(x,d,slots);result=lib.jm_w1_collect_raid_members(ctx)
            vm=Aperture(c,x=x,d=d,slots=slots);assert vm.run(0x7218)==("ret",0x7305)
            compare(vm,("collect",ctx,n,pattern,lock,dc,mode))
            assert vm.get(0x2a)==result and vm.get(0x9c)==direct[0x9c]
            assert vm.get(0xfe)==direct[0xfe] and vm.get(0xff)==direct[0xff]
            counts["transfer_setup"]+=sum(a==0xf781 and v==1 for a,v in vm.writes);counts["collect"]+=1
        for ctx,flags,pattern,gate,b9 in product(range(3),range(16),range(4),range(4),(0,1)):
            base=0xd200;n=4
            x={base+i:rng.randrange(256) for i in range(512)}
            x.update({base+12:ctx,base+13:flags,0xf7df:n,0xf781:0,0xf7dc:0,0xf787:1,0xfda9:0x11,0xe78c:5,0xeb60:int(gate==3),0xe7c9:int(gate==2),0xfca2:int(gate==1)})
            # Valid all-active, one transfer+members, one invalid, mixed.
            slots=[(1,0,0)]*8
            if pattern==1:slots[0]=(0,0,1)
            if pattern==2:slots[0]=(0,0,0)
            if pattern==3:slots[1]=(0,1,1)
            ring(x);d={0x1a:base>>8,0x1b:0,0x2c:root>>8,0x2d:root&255,0xb9:b9,0xb6:1,0xbe:2,0xc9:2}
            init(x,d,slots);result=lib.jm_w1_modify_raid(base,root)
            vm=Aperture(c,x=x,d=d,slots=slots)
            assert vm.run(0x703a,stop=0x8272 if result==1 else None)==(("stop",0x8272) if result==1 else ("ret",0x7121 if result==2 else 0x7128))
            compare(vm,("modify",ctx,flags,pattern,gate,b9))
            if result==2:validate_enqueue(vm,0x9dc7)
            if result==1:assert vm.get(0xc6)==1
            counts["modify"]+=1
        result={"baseline_sha256":BASE,**counts,"total":counts["create"]+counts["collect"]+counts["modify"],"scope":"target-oriented C ingress with external bus/direct adapter; host differential only; selector fixtures; original shared finalizer and async continuations excluded"}
        a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
