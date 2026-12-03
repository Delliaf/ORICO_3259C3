#!/usr/bin/env python3
"""W2 foreground post-callback selection and status gate differential.
Owner-local original reference; no endpoint operations or device access.
"""
import ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
sys.path.insert(0,str(root/"phase14"))
from test_lift import CPU,R,W
lift=root/"phase15/out/w2_lift_LOCAL.c"
assert hashlib.sha256(lift.read_bytes()).hexdigest()=="449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463"
class Foreground(C.Structure):
    _fields_=[("foreground",C.c_uint16),("status",C.c_uint8),("error",C.c_uint8),("logical",C.c_uint8),("flag20",C.c_uint8),("flag22",C.c_uint8)]
counts={};steps=reads=writes=0
with tempfile.TemporaryDirectory() as td:
    td=pathlib.Path(td)
    flags=["gcc","-std=c11","-O0","-Wall","-Wextra","-Werror","-fPIC","-shared"]
    subprocess.run(flags+["-I"+str(root/"phase14"),"-I"+str(root/"phase15"),str(lift),"-o",str(td/"ref.so")],check=True)
    adapter=td/"adapter.c"
    adapter.write_text("#include <stdint.h>\ntypedef uint8_t(*R)(uint16_t);typedef void(*W)(uint16_t,uint8_t);static R r;static W w;void init(R a,W b){r=a;w=b;}uint8_t jm_xread(uint16_t a){return r(a);}void jm_xwrite(uint16_t a,uint8_t b){w(a,b);}\n")
    subprocess.run(flags+[str(pathlib.Path(__file__).with_name("jm_w2_foreground24.c")),str(adapter),"-o",str(td/"model.so")],check=True)
    ref=C.CDLL(str(td/"ref.so"));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    model=C.CDLL(str(td/"model.so"));RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8)
    model.init.argtypes=[RX,WX];model.init.restype=None
    model.jm_foreground_select.argtypes=[C.POINTER(Foreground)];model.jm_foreground_select.restype=None
    for name in ("jm_foreground_ready","jm_status_ready"):
        f=getattr(model,name);f.argtypes=[C.c_uint8];f.restype=C.c_uint8
    model.jm_engine_busy.argtypes=[];model.jm_engine_busy.restype=C.c_uint8
    def compare(bank,psw,ie,entry,mem,s,kind):
        global steps,reads,writes
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65]
        cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.pc=entry;v.code=cb;v.code_size=len(code)
        for k,z in ((0x81,0x6f),(0xd0,psw),(0xa8,ie),(0xe8,0x12),(0x41,s.status),(0x42,s.error),(0x40,s.logical),(0x20,s.flag20),(0x22,s.flag22),(0x54,0xdf),(0x55,0x5e),(0x5c,s.foreground>>8),(0x5d,s.foreground&255)):v.put(k,z)
        a=dict(mem);b=dict(mem);tr=[];tm=[];missing=[]
        @R
        def rd(_,addr,p):
            if addr not in a:missing.append((v.pc,addr));return 1
            p[0]=a[addr];tr.append(("r",addr,p[0]));return 0
        @W
        def wr(_,addr,value):
            a[addr]=value;tr.append(("w",addr,value));return 0
        @RX
        def mr(addr):
            if addr not in b:missing.append(("model",addr));return 0
            value=b[addr];tm.append(("r",addr,value));return value
        @WX
        def mw(addr,value):
            b[addr]=value;tm.append(("w",addr,value))
        v.xread=rd;v.xwrite=wr;model.init(mr,mw)
        v.push_pc(0xffff)
        for _ in range(5000):
            if v.pc==0xffff:break
            pc=v.pc;rc=ref.w2_step(C.byref(v));assert rc==0,(hex(pc),rc,missing,tr[-5:]);steps+=1
        else:raise AssertionError(("limit",hex(v.pc)))
        assert v.get(0x81)==0x6f and v.get(0xa8)==ie and v.get(0xe8)==0x12
        if entry==0x7710:
            model.jm_foreground_select(C.byref(s))
            assert (v.get(0x52),v.get(0x53))==(0xdf,0x5e)
            assert (v.get(0x5c)<<8|v.get(0x5d),v.get(0x41),v.get(0x42),v.get(0x40),v.get(0x20),v.get(0x22))==(s.foreground,s.status,s.error,s.logical,s.flag20,s.flag22),(kind,s.status,tr,tm)
        else:
            result={0xd95d:lambda:model.jm_foreground_ready(s.flag20&1),0xd503:lambda:model.jm_status_ready(s.flag20&1),0xcfda:model.jm_engine_busy}[entry]()
            assert (v.get(0xd0)>>7)==result,(hex(entry),mem,result)
        assert not missing and tr==tm and a==b,(kind,mem,tr,tm,missing)
        counts[kind]=counts.get(kind,0)+1
        reads+=sum(x[0]=="r" for x in tr);writes+=sum(x[0]=="w" for x in tr)
    for bank,psw in itertools.product(range(2),(0,8,16,24)):
        base={0x3456:1,0x341c:0,0x341d:1,0x343e:0x12,0x343f:0x34,**dict.fromkeys(range(0x7060,0x7064),0),0x3488:0xa5}
        # Entire status byte domain; other state combinations are targeted below.
        for status in range(256):
            compare(bank,psw,0x81,0x7710,base,Foreground(0x7710,status,1,0,1,0),"status_domain")
        for status,direction,flag2,gate,length,logical in itertools.product((3,4,5,6,7,8,9,10,11,14,15),(0,1),(0,4),(0,1,2),(0,1,256),(0,15)):
            m=dict(base);m.update({0x3456:0 if gate==1 else 1,0x341c:length>>8,0x341d:length&255})
            compare(bank,psw,0,0x7710,m,Foreground(0x7710,status,0,logical,direction|flag2,2 if gate else 0),"route_gate")
        for status,direction,logical,position in itertools.product((14,15),(0,1),(14,15),range(5)):
            m=dict(base);m[0x3496]=0xa5
            if position<4:m[0x7060+position]=0x80
            compare(bank,psw,0x81,0x7710,m,Foreground(0x7710,status,1,logical,direction|4,0),"operand_gate")
        for direction,value in itertools.product((0,1),range(256)):
            for entry,a,kind in ((0xd95d,0x50e5 if direction else 0x006b,"foreground_ready"),(0xd503,0x50e6 if direction else 0x007b,"status_ready")):
                compare(bank,psw,0x81,entry,{a:value},Foreground(0x7710,4,0,0,direction,0),kind)
        for x,y,z in itertools.product((0,1,0x80,0xff),repeat=3):
            compare(bank,psw,0x81,0xcfda,{0x7026:x,0x6387:y,0x714c:z},Foreground(0x7710,3,1,0,0,0),"engine_busy")
print(json.dumps({"cases":counts,"total_cases":sum(counts.values()),"ordered_reads":reads,"ordered_writes":writes,"original_translation_steps":steps,"scope":"original foreground selection after actual no-op response callback; exact logical state and ordered XDATA; explicit read-only gate observations"},sort_keys=True,indent=2))
