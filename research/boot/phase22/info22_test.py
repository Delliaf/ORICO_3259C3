#!/usr/bin/env python3
"""Offline W1 information packet bodies, synthetic aperture and stream inputs."""
import argparse,ctypes as C,hashlib,json,random,subprocess,tempfile
from pathlib import Path
from itertools import product
from audit import load
from window1_codec import transform,verify_inner
import vm_w1
BASE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
ZIP="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
# Add four standard 8051 opcodes missing from the prior bounded interpreter.
# Do not mutate prior VM source on disk.
source=Path(vm_w1.__file__).read_bytes()
assert hashlib.sha256(source).hexdigest()=="814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e"
source=source.decode()
anchor="            elif op==0x54:self.a &= b()"
assert source.count(anchor)==1
source=source.replace(anchor,anchor+"\n            elif op==0x55:self.a &= self.get(b())\n            elif op==0x95:v=self.a-self.get(b())-self.c;self.a=v;self.c=int(v<0)\n            elif op==0x42:a=b();self.put(a,self.get(a)|self.a)\n            elif op==0xc5:a=b();v=self.get(a);self.put(a,self.a);self.a=v")
ns={};exec(compile(source,"<extended-fragment-vm>","exec"),ns);VM=ns["VM"]
u8=C.c_uint8;p8=C.POINTER(u8)
class Trace(VM):
    def __init__(self,*args,streams=None,**kw):
        self.streams={a:iter(v) for a,v in (streams or {}).items()};self.stream_reads=[];self.stream_writes=[];self.context=[];self.pointer_setup=[]
        super().__init__(*args,**kw)
    def get(self,a):
        if a in self.streams:
            v=next(self.streams[a]);self.stream_reads.append((a,v));return v
        return super().get(a)
    def put(self,a,v):
        super().put(a,v)
        if a in (0x96,0x9b):self.context.append((a,v&255))
        if a==0xf2:self.stream_writes.append(v&255)
        if a in (0xfe,0xff):self.pointer_setup.append((a,v&255))
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("baseline",type=Path);ap.add_argument("output",type=Path)
    a=ap.parse_args()
    assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(a.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    enc=raw[0x1000:0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
    c=transform(enc);assert verify_inner(c) and transform(c)==enc;c=c[:-4]
    with tempfile.TemporaryDirectory() as td:
        so=Path(td)/"test.so"
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC",str(Path(__file__).with_name("jm_info22.c")),"-o",str(so)],check=True)
        lib=C.CDLL(str(so))
        for name,n in (("jm_all_sata",4),("jm_all_raid",4),("jm_sata_detail_prefix",4),("jm_raid_detail",7),("jm_sata_detail_tail",2)):
            f=getattr(lib,name);f.argtypes=[p8]*n;f.restype=None
        rng=random.Random(2205)
        def fixture(base,i=0,n=0):
            p=bytearray(rng.randrange(256) for _ in range(512));p[12]=i
            x={}
            for start,size in ((0xfd00,256),(0xf700,256),(0xea00,256),(0xeb00,256),(0xec00,256)):
                for j in range(size):x[start+j]=rng.randrange(256)
            s={k:rng.randrange(256) for k in (0xa1,0xed,0xee,0xef,0xb6,0xb9,0xc9)}
            s[0xca]=n
            return p,x,s
        def arr(x,n):
            out=(u8*n)()
            for k,v in x.items():out[k]=v
            return out
        def machine(base,p,x,s,streams):
            return Trace(c,x={**x,**{base+i:v for i,v in enumerate(p)}},d={**s,0x1a:base>>8,0x1b:0},streams=streams)
        def buf(vm,base):return bytes(vm.x[base+i] for i in range(512))
        def verify_stream(vm,reg,values):assert [v for a,v in vm.stream_reads if a==reg]==list(values)
        def verify_out(vm,base,want,offsets):
            assert buf(vm,base)==bytes(want),[(hex(i),buf(vm,base)[i],want[i]) for i in range(512) if buf(vm,base)[i]!=want[i]]
            assert [(addr-base,v) for addr,v in vm.writes if base<=addr<base+512]==[(i,want[i]) for i in offsets] or False
        counts={"all_sata_cases":0,"all_raid_cases":0,"sata_detail_prefix_cases":0,"sata_detail_full_cases":0,"raid_detail_cases":0}
        for base,seed,valid,busy in product((0xd200,0xd400),range(32),(0,1),(0,1)):
            p,x,s=fixture(base);x[0xfd1b]=valid;x[0xfd56]=busy
            f2=bytes(rng.randrange(256) for _ in range(16))
            want=(u8*512)(*p);lib.jm_all_sata(want,arr(x,65536),arr(s,256),(u8*16)(*f2))
            vm=machine(base,p,x,s,{0xf2:f2});assert vm.run(0x6667,stop=0x8272)==("stop",0x8272)
            offsets=[16+80*i+j for i in range(4) for j in list(range(60,75))+[76,75,77,78,79]]+[11]
            verify_out(vm,base,want,offsets);verify_stream(vm,0xf2,f2)
            assert vm.context==[(0x96,i) for i in range(5)]
            assert vm.stream_writes==[x[0xfdd0+j] for _ in range(4) for j in range(4)]
            assert [(ad,v) for ad,v in vm.writes if not base<=ad<base+512]==[(0xfc84,60),(0xfc85,0),(0xfcf7,0x81)]*4
            ptr=[(0xfe,(base+16+80*i)&255) for i in range(4)]
            assert [v for ad,v in vm.pointer_setup if ad==0xfe]==[v for ad,v in ptr]
            counts["all_sata_cases"]+=1
        for base,seed,pending,mask in product((0xd200,0xd400),range(32),(0,1),(0,1)):
            p,x,s=fixture(base,n=seed);x[0xf75b]=pending;x[0xe7c8]=mask;s[0xb6]=1
            cd=bytes(rng.randrange(256) for _ in range(6))
            want=(u8*512)(*p);lib.jm_all_raid(want,arr(x,65536),arr(s,256),(u8*6)(*cd))
            vm=machine(base,p,x,s,{0xcd:cd});assert vm.run(0x6098,stop=0x8272)==("stop",0x8272)
            offsets=[]
            for i in range(3):
                off=16+96*i;offsets.extend(off+j for j in list(range(60,65))+([64] if mask else [])+list(range(65,71))+list(range(76,96)))
            # The first write to r[64] is the unmodified byte, then optional OR.
            assert buf(vm,base)==bytes(want)
            expected=[]
            for i in range(3):
                off=16+96*i
                for j in list(range(60,64))+[64]:
                    expected.append((base+off+j,x[0xf738] if j==64 else want[off+j]))
                if mask:expected.append((base+off+64,want[off+64]))
                expected.extend((base+off+j,want[off+j]) for j in list(range(65,71))+list(range(76,96)))
            expected.append((base+11,0))
            assert [(ad,v) for ad,v in vm.writes if base<=ad<base+512]==expected
            assert [(ad,v) for ad,v in vm.writes if not base<=ad<base+512]==[(0xfc84,60),(0xfc85,0)]*3
            verify_stream(vm,0xcd,cd)
            assert vm.context==[(0x9b,i) for i in range(4)]
            counts["all_raid_cases"]+=1
        for base,i,seed,valid,busy in product((0xd200,0xd400),range(4),range(8),(0,1),(0,1)):
            p,x,s=fixture(base,i);x[0xfd1b]=valid;x[0xfd56]=busy
            f2=bytes(rng.randrange(256) for _ in range(4))
            want=(u8*512)(*p);lib.jm_sata_detail_prefix(want,arr(x,65536),arr(s,256),(u8*4)(*f2))
            vm=machine(base,p,x,s,{0xf2:f2});assert vm.run(0x437d,stop=0x4483)==("stop",0x4483)
            offsets=[13,14,15]+list(range(0x4c,0x58))+[j+k for k in range(4) for j in (0x60,0x64,0x68,0x6c)]+list(range(0x70,0x74))
            verify_out(vm,base,want,offsets);verify_stream(vm,0xf2,f2)
            assert vm.context==[(0x96,i)]
            assert vm.stream_writes==[x[0xfdd0+j] for j in range(4)]
            assert [(ad,v) for ad,v in vm.writes if not base<=ad<base+512]==[(0xfc84,60),(0xfc85,0),(0xfcf7,0x81)]
            counts["sata_detail_prefix_cases"]+=1
            lib.jm_sata_detail_tail(want,arr(x,65536))
            vm=machine(base,p,x,s,{0xf2:f2});assert vm.run(0x437d,stop=0x8272)==("stop",0x8272)
            tail=[0x90+0x80*k+j for k in range(2) for j in list(range(60,64))+list(range(65,70))+list(range(72,80))]
            verify_out(vm,base,want,offsets+tail+[11]);verify_stream(vm,0xf2,f2)
            # EC18:19 is assembled big-endian in two writes per sub-context.
            mm=[(ad,v) for ad,v in vm.writes if not base<=ad<base+512]
            expected=[(0xfc84,60),(0xfc85,0),(0xfcf7,0x81)]
            for k in range(2):
                v=0xe5a4+60*(2*i+k)
                expected += [(0xec18,0xe5),(0xec19,0xa4),(0xec19,v&255),(0xec18,v>>8),(0xfc84,60),(0xfc85,0)]
            assert mm==expected
            assert vm.get(0xfc)|vm.get(0xfd)<<8 == 0xe5a4+60*(2*i+1)
            assert vm.get(0xfe)|vm.get(0xff)<<8 == base+0x110
            counts["sata_detail_full_cases"]+=1
        for base,i,n,seed in product((0xd200,0xd400),range(4),range(11),range(4)):
            p,x,s=fixture(base,i,n);x[0xf75b]=seed&1;x[0xe7c8]=seed&2;s[0xb6]=2
            cd,cb,cf,ce=(bytes(rng.randrange(256) for _ in range(k)) for k in (2,6,40,40))
            want=(u8*512)(*p);lib.jm_raid_detail(want,arr(x,65536),arr(s,256),*( (u8*len(b))(*b) for b in (cd,cb,cf,ce)))
            vm=machine(base,p,x,s,{0xcd:cd,0xcb:cb,0xcf:cf[:4*n],0xce:ce[:4*n]})
            assert vm.run(0x4971,stop=0x8272)==("stop",0x8272)
            assert buf(vm,base)==bytes(want),[(hex(j),buf(vm,base)[j],want[j]) for j in range(512) if buf(vm,base)[j]!=want[j]]
            for reg,vals in ((0xcd,cd),(0xcb,cb),(0xcf,cf[:4*n]),(0xce,ce[:4*n])):verify_stream(vm,reg,vals)
            assert [(ad,v) for ad,v in vm.writes if not base<=ad<base+512]==[(0xfc84,60),(0xfc85,0),(0xf790,5)]
            assert vm.get(0x9c)==n and vm.context==[(0x9b,i)]
            counts["raid_detail_cases"]+=1
        result={"baseline_sha256":BASE,**counts,"total":sum(counts.values()),"scope":"bounded original CPU and independent host C; synthetic register values, no aperture side effects, DMA payload or hardware execution; all four information bodies, CPU-only"}
        a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
