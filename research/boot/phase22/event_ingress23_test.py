#!/usr/bin/env python3
"""W1 logical IRQ0/IRQ13 event producers and initial task transitions.
Original CPU fragment execution vs independent target-oriented C. Explicit
flat bus/IRQ frame fixtures; not physical interrupt delivery or native ABI."""
import argparse,ctypes as C,hashlib,json,random,subprocess,tempfile
from pathlib import Path
from itertools import product
from audit import load,dec
from window1_codec import transform,verify_inner
from info22_test import VM
from raid_ingress22_test import ADAPTER
BASE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
ZIP="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
u8=C.c_uint8;u16=C.c_uint16
def main():
    ap=argparse.ArgumentParser();ap.add_argument("baseline",type=Path);ap.add_argument("output",type=Path);a=ap.parse_args()
    assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(a.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    enc=raw[0x1000:0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
    c=transform(enc);assert verify_inner(c) and transform(c)==enc;c=c[:-4]
    assert c[0x974b]==0x10
    with tempfile.TemporaryDirectory() as td:
        td=Path(td);so=td/"test.so";adapter=td/"adapter.c";adapter.write_text(ADAPTER)
        src=Path(__file__).resolve().parent
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC","-I",str(src),str(src/"jm_w1_event_ingress.c"),str(adapter),"-o",str(so)],check=True)
        lib=C.CDLL(str(so))
        for name,restype in (("jm_w1_irq0_event",None),("jm_w1_irq13_prefix",u8),("jm_w1_initial_task",u8)):
            f=getattr(lib,name);f.argtypes=[u16];f.restype=restype
        xm=(u8*65536).in_dll(lib,"xm");direct=(u8*256).in_dll(lib,"direct")
        wa=(u16*2048).in_dll(lib,"wa");wv=(u8*2048).in_dll(lib,"wv");wn=C.c_uint.in_dll(lib,"wn")
        rng=random.Random(2302)
        counts={"irq0":0,"irq13":0,"initial":0,"irq0_enqueues":0,"irq13_enqueues":0,"irq13_prefix_stops":0,"writes":0}
        roots=(0xe7d9,0xec1a)
        def ring(x,cursor):
            # Real startup ring: both nodes point at each other.
            for p,q in (roots,roots[::-1]):
                for off in (2,4):x[p+off]=q>>8;x[p+off+1]=q&255
            return {0x2c:cursor>>8,0x2d:cursor&255}
        def init(x,d):
            C.memset(xm,0,65536);C.memset(direct,0,256);wn.value=0
            for k,v in x.items():xm[k]=v
            for k,v in d.items():direct[k]=v
        def compare(vm,key,regs):
            want=[(wa[i],wv[i]) for i in range(wn.value)]
            assert vm.writes==want,(key,vm.writes,want)
            assert all(xm[k]==v for k,v in vm.x.items()),key
            for k in regs:assert direct[k]==vm.get(k),(key,hex(k),direct[k],vm.get(k))
            counts["writes"]+=wn.value
        def irq0(x,d,cursor,key):
            d.update(ring(x,cursor));x[0xe7e4]=1
            d.update({0xe0:0xa5,0xf0:0x5a,0x82:0x34,0x83:0x12,0xd0:0,0x86:0,0x81:0x5f,0xa8:0x85})
            init(x,d);lib.jm_w1_irq0_event(cursor)
            vm=VM(c,x=x,d=d);assert vm.run(3)==("reti",0x6f4a)
            compare(vm,key,(0x9a,0x9b,0xc6,0xd1,0xd2,0xd3,0xf5,0x4c,0x4d,0x4e,0x4f))
            assert not vm.stack and not vm.ret
            for k in (0xe0,0xf0,0x82,0x83,0xd0,0x81):assert vm.get(k)==d[k]
            counts["irq0"]+=1
            counts["irq0_enqueues"]+=sum(a in (0xe7a4,0xe7aa) for a,v in vm.writes)
        # Meaningful branch fixtures for actual 67A2; combine the two
        # selectors, status/queue variations, not an exhaustive Cartesian
        # product of unrelated hardware registers.
        for cursor,bit82,d2,route,variant in product(roots,(0,1),(0,4,255),range(15),range(4)):
            x={0xf8ff:rng.randrange(256),0xf8f0:1,0xf8f2:int(route<8),0xf8f5:15 if variant&1 else 0}
            if route==0: # E1/A0/E7E5 snapshot
                x.update({0xf8e1:1,0xf8a0:int(variant&1),0xe7e5:int(not variant&1),0xf8c8:0x55,0xf8f5:0})
            elif route in (1,2,3,4): # real 7D0C producer variants
                x.update({0xf8e1:1,0xf8a1:1,0xfc3a:variant>>1,0xf8f5:15,0xfcd5:0x84,0xe7ae:int(route==1),0xf8e2:int(route==2),0xfdc8:int(route==3),0xf8c8:0 if route==3 else variant,0xfd36:variant&1})
            elif route==5:x.update({0xf8e2:1,0xf8a3:1})
            elif route==6:x.update({0xf8e0:1,0xf893:variant&1})
            elif route==7:x.update({0xf8e7:1,0xfcf0:variant&1,0xfc3a:variant>>1})
            elif route==8:x[0xf8e3]=1
            elif route==9:x[0xf8e5]=1
            elif route==10:x[0xf8e6]=1
            elif route==11:x.update({0xf8e0:1,0xfda5:variant&1,0xf7ac:variant>>1})
            elif route==12:x.update({0xf8e7:1,0xfcf0:variant&1})
            elif route==13:x[0xf8ea]=1
            # 14 defaults; route7 EA branch also tested below.
            x.update({0xf705:2,0xf704:variant,0xfbe1:0x10 if variant&1 else 0,0xfbdc:variant>>1,0xf2fc:1,0xf211:variant&1})
            d={0x80:bit82*4,0xd2:d2,0xd1:0xa5,0xd3:0x5a,0x9b:1}
            irq0(x,d,cursor,("irq0",cursor,bit82,d2,route,variant))
        # F8F3 prioritizes its own event over F8F0. Real 9356 branches and
        # context cleanup. Use three bounded contexts, varied guard state.
        for cursor,ctx,route,retain in product(roots,range(3),range(8),(0,1)):
            x={0xf8f3:1,0xf8f0:1,0xf8ff:ctx,0xf7e4:retain,0xf705:ctx,0xf704:0,
               0xeb70+ctx:0x10 if route!=0 else 0,0xf730:1}
            if route==1:x[0xf8e2]=1
            elif route==2:x[0xf7c8]=1
            elif route==3:x[0xf8c8]=1
            elif route==4:x.update({0xf8c8:1,0xf705:(ctx+1)%3})
            elif route==5:x.update({0xf8c8:1,0xf704:1})
            elif route==6:x[0xf7c8]=0
            elif route==7:x.update({0xfbe1:16,0xfbdc:1,0xf2fc:0})
            irq0(x,{0x9b:ctx,0xd2:2},cursor,("irq0 F8F3",ctx,route,retain))
        for cursor,f2,f3,ea in product(roots,(0,1),(0,1),(0,1)):
            irq0({0xf8f0:1,0xf8f2:f2,0xf8ea:ea,0xfbe1:16,0xfbdc:1,0xf2fc:1,0xf211:f3},{},cursor,("EA tail",f2,f3,ea))
        for cursor,route,tail in product(roots,range(5),range(4)):
            x={0xf8f0:int(route!=0),0xf8f2:1,0xfbe1:16 if tail&1 else 0,
               0xfbdc:1,0xf2fc:1,0xf211:tail>>1}
            if route==1:x[0xf8ea]=1
            if route==2:x[0xf8e1]=1
            if route==3:x[0xf8e2]=1
            if route==4:x[0xf8e0]=1;x[0xf893]=1
            irq0(x,{0xd1:0x55,0xd3:0x66},cursor,("extra branch",route,tail))
        for cursor,fc3b,busy,stop,e6 in product(roots,(0,1),(0,1),range(5),(0,2,3,255)):
            x={0xfc3b:fc3b,0xe7b7:busy,0xf7f0:int(stop==1),0xf3f0:int(stop==2),0xf0f0:int(stop==3),0xf1f0:int(stop==4)}
            d=ring(x,cursor);d.update({0xe6:e6,0xe0:0x56,0xf0:0x78,0x82:0xab,0x83:0xcd,0xd0:0,0x81:0x5f})
            if busy:
                # Busy flag with actual registered E7AF. Keep ring valid.
                other=roots[1] if cursor==roots[0] else roots[0]
                x[cursor+4]=0xe7;x[cursor+5]=0xaf;x[other+2]=0xe7;x[other+3]=0xaf
                x.update({0xe7b1:cursor>>8,0xe7b2:cursor&255,0xe7b3:other>>8,0xe7b4:other&255})
            init(x,d);rc=lib.jm_w1_irq13_prefix(cursor);assert rc==stop
            vm=VM(c,x=x,d=d)
            # Stop BEFORE the subordinate LCALL (no omitted side effects).
            boundary=(0x906a,0x9034,0x9040,0x904c,0x9058)[rc]
            res=vm.run(0x13,stop=None if rc==0 else boundary)
            assert res==(("reti",0x906a) if rc==0 else ("stop",boundary))
            compare(vm,("irq13",cursor,fc3b,busy,stop,e6),(0x96,0x4c,0x4d,0x50,0x51,0xe6))
            counts["irq13"]+=1;counts["irq13_prefix_stops"]+=int(bool(rc))
            counts["irq13_enqueues"]+=int(fc3b and not busy)
        for token,ready,port,ie in product((0xac0f,0xa0fb),(0,1,25,255),(0,1),(0,0x85)):
            x={0xe7e4:1,0xf69d:ready,0xf311:port};d={0x3f:token>>8,0x40:token&255,0xa8:ie}
            init(x,d);rc=lib.jm_w1_initial_task(token);assert rc==int(bool(ready))
            vm=VM(c,x=x,d=d);assert vm.run(token)[0]=="ret"
            compare(vm,("initial",token,ready,port,ie),(0x3f,0x40,0xa8))
            counts["initial"]+=1
        result={"baseline_sha256":BASE,**counts,"total":counts["irq0"]+counts["irq13"]+counts["initial"],"scope":"logical IRQ0 full bounded body, IRQ13 prefix (no unimplemented subordinate), initial task steps; original CPU vs independent C; flat status observations, gated logger, no native interrupt ABI or physical events"}
        a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
