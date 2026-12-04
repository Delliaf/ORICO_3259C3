"""Pinned original W2 callback and local response tests; explicit observations only."""
import ctypes as C
import hashlib, itertools, json, pathlib, subprocess, sys, tempfile
P=pathlib.Path(__file__).resolve().parent
sys.path[:0]=[str(P/'phase16/phase2'),str(P/'phase16/phase10')]
from audit import load
from vm_w1 import VM as OldVM
source=pathlib.Path(sys.modules[OldVM.__module__].__file__).read_bytes()
assert hashlib.sha256(source).hexdigest()=='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'
s=source.decode().replace('elif op==0x90:self.dp=word()', 'elif op==0x73:p=(self.a+self.dp)&65535\n            elif op==0xe6:self.a=self.get(self.r(0))\n            elif op==0x53:a=b();self.put(a,self.get(a)&b())\n            elif op==0x90:self.dp=word()')
ns={};exec(s,ns)
class VM(ns['VM']):
    def bit(self,k):return (self.get(0x20+k//8)>>(k%8))&1 if k<128 else super().bit(k)
    def setbit(self,k,v):
        if k<128:
            a=0x20+k//8;self.put(a,(self.get(a)&~(1<<(k%8)))|(v<<(k%8)))
        else:super().setbit(k,v)
raw=load(str(P/'binaries_only.zip'));assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
code=raw[0x10000:0x1df65];assert code==raw[0x30000:0x3df65]
counts=dict(callback=0,waiting=0,unmapped=0,unmapped_clean=0,ordered_writes=0,headers=0,recovery_good_headers=0,check_condition=0,good=0,irq=0,irq_transitions=0,negative=0)
def fixture(status,err,direction,active,ctx,prior,ready=1,link=1):
    v=VM(code,{0x7096:status,0x7097:err,0x7098:ready,0x6387:active,0x7019:0xe9,0x5056:0x91,0x3513:0x66,0x3488+ctx:0x26 if prior else 0}, {0x40:ctx,0x41:2,0x42:prior,0x47:14,0x4a+ctx:0xa7,0x34:3,0x58:0xdf,0x59:0x58,0x5c:0xab,0x5d:0xd3,0xa8:0x80})
    v.setbit(0x0f,1);v.setbit(0x7b,link);v.setbit(2,direction);return v
with tempfile.TemporaryDirectory() as td:
    so=pathlib.Path(td)/'o.so';subprocess.run(['gcc','-std=c11','-Wall','-Wextra','-Werror','-pedantic','-shared','-fPIC','-O2',str(P/'jm_w2_completion23.c'),'-o',str(so)],check=True)
    lib=C.CDLL(str(so));x=(C.c_uint8*65536).in_dll(lib,'x');d=(C.c_uint8*256).in_dll(lib,'d');wa=(C.c_uint16*512).in_dll(lib,'wa');wv=(C.c_uint8*512).in_dll(lib,'wv');wn=C.c_uint.in_dll(lib,'wn')
    def compare(v):
        C.memset(x,0,65536);C.memset(d,0,256);wn.value=0
        for k,b in v.x.items():x[k]=b
        for k,b in v.d.items():d[k]=b
        lib.complete();assert v.run(0x6a76,0x6a93)==('stop',0x6a93)
        assert v.writes==list(zip(wa[:wn.value],wv[:wn.value]))
        assert all(v.get(k)==d[k] for k in (0x34,0x40,0x41,0x42,0x5c,0x5d,0x6c,0x6d,0x22,0x2f))
        counts['callback']+=1;counts['ordered_writes']+=wn.value
    for s,e,di,ac,pr in itertools.product(range(256),(0,1,2,4,8,16,32,64,128,255),(0,1),(0,1),(0,1)):
        v=fixture(s,e,di,ac,7,pr);compare(v)
        if (s&0xe1)==0:
            assert v.get(0x42)==pr;counts['unmapped']+=1;counts['unmapped_clean']+=not pr
    for ctx,di,ac,pr,rd,ln in itertools.product((0,7,14,15,16),(0,1),(0,1),(0,1),(0,1),(0,1)):
        v=fixture(0x41,0x40,di,ac,ctx,pr,rd,ln);compare(v)
        if ln and not rd:assert not v.writes and v.get(0x5c)==0xab;counts['waiting']+=1
    # Sequential original callback -> response builder, no synthetic success override.
    for s,e,di,mode,pr,lane in itertools.product((0,0x10,0x40,0x41,0x80,0x20,0x21),(0,0x40,0x80),(0,1),(0,1),(0,1),(0,7)):
        v=fixture(s,e,di,0,7,pr);v.x.update({0x35d1:0x12,0x35d2:0x34,0x780d:lane<<5,0x41e3:9,0x41ea:11,0x3488:0x55,0x50e5:1,0x50e6:8,0x6b:0x80,0x7b:1});v.setbit(0,mode)
        assert v.run(0x6a76,0x6a93)==('stop',0x6a93)
        err=v.x[0x348f];status=2 if v.get(0x42) else 0
        assert v.run(0x6a76,0x6a93)==('stop',0x6a93)
        assert (v.get(0x5c),v.get(0x5d))==(0xb9,0x74)
        assert [v.x.get(a,0) for a in range(0x4b10,0x4b20)]==[3,0,0x12,0x34,0,0,status,0,0,0,0,0,0,0,0,18 if err else 0]
        if err:
            at=0x5beb+((3*err)&255)
            assert [v.x[0x4b20+i] for i in (0,2,7,12,13)]==[0x70,code[at],0x0a,code[at+1],code[at+2]]
        assert v.x[0x348f]==0 and v.x[0x3488]==0x55
        assert v.x[0x41e3]==9-(lane==0) and v.x[0x41ea]==11-(lane==7)
        assert v.x[0x7028 if mode else 0x68]==16+(18 if err else 0)
        counts['headers']+=1;counts['check_condition']+=status==2;counts['good']+=status==0
        counts['recovery_good_headers']+=status==0 and (s&0xe1)!=0x40
    # Actual IRQ vector, all three event bits, explicit UART-ready fixture.
    for old,new,ev,stage in itertools.product((0,1),(0,1),(0,2,8,128,130,136,138),(0,3)):
        v=fixture(0x41,0x40,0,0,7,0,link=old);v.put(0x34,stage);v.put(0x98,2);v.x.update({0x7000:1,0x7018:ev,0x7095:2*new,**{0x634c+i:1<<i for i in range(4)}})
        assert v.run(0x0013)==('reti',0x7447) and not v.stack
        transition=bool(ev&128 and stage==3 and old!=new)
        assert v.bit(0x7b)==(new if ev&128 and stage==3 else old)
        assert v.bit(0x75)==transition
        if transition:assert v.get(0x99)==(0x52 if new else 0x59)
        if ev&2:assert v.x[0x4b04]==0x41 and v.x[0x4b05]==0x40 and v.x[0x78e4]==0x40
        if ev&8:assert v.x[0x78e3]==0x40
        counts['irq']+=1;counts['irq_transitions']+=transition
    # Negative controls modify only an in-memory copy, never the baseline.
    for addr,value,s,e in ((0xabf6,0x41,0x40,0),(0xa19c,0x22,0x41,0x40)):
        v=fixture(s,e,0,0,7,0);bad=bytearray(code);bad[addr]=value;v.code=bad
        try:compare(v)
        except AssertionError:counts['negative']+=1
        else:raise AssertionError('mutant escaped')
print(json.dumps(counts,sort_keys=True,indent=2))
