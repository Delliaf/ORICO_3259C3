#!/usr/bin/env python3
"""W01-DIAG1: read-only logger/serial evidence. No vendor utility or device execution."""
import argparse, hashlib, json, re, subprocess, tempfile, zipfile
from pathlib import Path
from itertools import product
from audit import load,dec
from window1_codec import transform,verify_inner
import vm_w1
BASE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
ZIP="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
MP={
    "1.16.14.34":"604fdddbcadfdf2fb610586a4368f555be6fcce69da09237716b05714e9d945e",
    "1.16.16.5":"50428e2cee33d85631c396e195954e18915a13be0028ad37327eaa78907a9bea",
}
def sha(b):return hashlib.sha256(b).hexdigest()
def hx(i):return f"{i:04X}"
def hits(c,s):return [hx(m.start()) for m in re.finditer(re.escape(bytes.fromhex(s)),c)]
source=Path(vm_w1.__file__).read_bytes()
assert sha(source)=="814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e"
source=source.decode()
anchor="            elif op==0x54:self.a &= b()"
assert source.count(anchor)==1
source=source.replace(anchor,anchor+"\n            elif op==0x53:a=b();self.put(a,self.get(a)&b())\n            elif op==0x43:a=b();self.put(a,self.get(a)|b())")
ns={};exec(compile(source,"<diag-local-fragment-vm>","exec"),ns);VM=ns["VM"]
class Serial(VM):
    # Synthetic ready signal. SFR99 byte and SFR98 bit1 are distinct.
    def __init__(self,*args,delay=0,stuck=False,pre_ready=False,**kw):
        self.tx=[];self.irq_during=[];self.polls=0;self.delay=delay
        self.left=0;self.pending=pre_ready;self.stuck=stuck;self.ready=pre_ready
        super().__init__(*args,**kw)
    def advance(self):
        self.polls+=1
        if self.pending and not self.stuck:
            if self.left==0:self.ready=True
            else:self.left-=1
        return self.ready
    def get(self,a):
        v=super().get(a)
        if a==0x98:return (v&0xfd)|(2 if self.advance() else 0)
        return v
    def bit(self,k):
        if k==0x99:return int(self.advance())
        return super().bit(k)
    def setbit(self,k,v):
        if k==0x99:
            self.ready=bool(v)
            if not v:self.pending=False
        else:super().setbit(k,v)
    def put(self,a,v):
        if a==0x99:
            self.tx.append(v&255);self.irq_during.append(super().get(0xa8)>>7)
            self.ready=False;self.pending=True;self.left=self.delay
        if a==0x98 and not (v&2):self.ready=False;self.pending=False
        super().put(a,v)
def strings(c,entries):
    out={}
    for entry in entries:
        direct=hits(c,f"12{entry:04x}")
        tail=hits(c,f"02{entry:04x}")
        const=[]
        for addr in direct+tail:
            p=int(addr,16)
            if p>=4 and c[p-4]==0x7e and c[p-2]==0x7f:
                t=c[p-3]*256+c[p-1]
                end=c.find(b'\0',t,min(t+200,len(c)))
                if end>=0 and all(v in (9,10,13) or 32<=v<127 for v in c[t:end]):
                    const.append({"call":addr,"code_pointer":hx(t),"length":end-t})
        out[hx(entry)]={"raw_lcall":direct,"raw_ljmp":tail,"literal_string_candidates":const}
    return out
def pe_resources(path):
    b=path.read_bytes()
    s=subprocess.check_output(["objdump","-p",str(path)],text=True)
    h=subprocess.check_output(["objdump","-h",str(path)],text=True)
    base=int(re.search(r"^ImageBase\s+([0-9a-f]+)",s,re.M)[1],16)
    ss=[(int(m[2],16),int(m[3],16),int(m[4],16)) for m in re.finditer(r"^\s*\d+\s+(\S+)\s+([0-9a-f]{8})\s+([0-9a-f]{8})\s+[0-9a-f]{8}\s+([0-9a-f]{8})",h,re.M)]
    out={}
    for m in re.finditer(r"Entry: name:[^\n]*\]: (JMS56[^,]+MFG),.*?Leaf: Addr: 0x([0-9a-f]+), Size: 0x([0-9a-f]+)",s,re.S):
        n,rva,nbytes=m.groups();va=base+int(rva,16);nbytes=int(nbytes,16)
        o=next(o+va-v for l,v,o in ss if v<=va and va+nbytes<=v+l);c=b[o:o+nbytes]
        out[n]={"sha256":sha(c),"size":len(c),"sc50_raw":hits(c,"759850"),"tx_poll_raw":hits(c,"e59830e1fb5398fd8f9922"),"direct_rx_candidate_raw":hits(c,"e599")}
    return out
def main():
    ap=argparse.ArgumentParser()
    for n in ("baseline","mp_old","mp_new","output"):ap.add_argument(n,type=Path)
    a=ap.parse_args()
    assert sha(a.baseline.read_bytes())==ZIP
    raw=load(a.baseline);assert len(raw)==524288 and sha(raw)==BASE
    codes={}
    for i,base in enumerate((0,0x20000)):
        enc=raw[base+0x1000:base+0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
        c=transform(enc);assert verify_inner(c) and transform(c)==enc;codes["W1b"+str(i)]=c[:-4]
    w=raw[0x10000:0x1df65];assert w==raw[0x30000:0x3df65];codes["W2"]=w
    entries={"W1b0":[0x8cfa,0x9aa3,0x9cea,0xa5f7,0xa8d1,0xa952],"W1b1":[0x1a8f,0x20a0,0x2114,0x24bb,0x25ad,0x262d],"W2":[0xd6ef,0xd8b3,0xdcd9,0xdce4,0xdcef,0xddae,0xce80]}
    catalog={name:strings(codes[name],e) for name,e in entries.items()}
    w1_cases=stuck_cases=w2_cases=init_cases=0
    # Actual original string pointers plus synthetic CODE data in isolated fixture.
    for name,entry,gate,ret,wait,init,ptrs in (
        ("W1b0",0x9cea,0xe7e4,0x9d21,0x9d00,0xa7ca,(0x971f,0x3dc5)),
        ("W1b1",0x2114,0xd265,0x214b,0x212a,0x269a,(0x1a21,0x0479))):
        c=codes[name]
        for ptr,flag,ea,bank,delay in product(ptrs,(0,1,255),(0,1),range(4),(0,2)):
            text=c[ptr:c.index(0,ptr)]
            assert text and len(text)<200
            vm=Serial(c,x={gate:flag},d={0xd0:bank*8,bank*8+6:ptr>>8,bank*8+7:ptr&255,0xa8:0x15|(ea<<7)},delay=delay)
            assert vm.run(entry)==("ret",ret)
            expected=[] if flag else [v for ch in text for v in ([ch,13] if ch==10 else [ch])]
            assert vm.tx==expected and all(v==0 for v in vm.irq_during)
            assert vm.get(0xa8)==(0x15|(ea<<7)) and vm.reads==[gate] and not vm.writes
            w1_cases+=1
        for ea,bank in product((0,1),range(4)):
            ptr=ptrs[0]
            vm=Serial(c,x={gate:0},d={0xd0:bank*8,bank*8+6:ptr>>8,bank*8+7:ptr&255,0xa8:ea<<7},stuck=True)
            try:vm.run(entry,limit=300)
            except ValueError as exc:assert str(exc)==f"limit {wait:04x}"
            else:raise AssertionError("unexpected return")
            assert len(vm.tx)==1 and vm.get(0xa8)&128==0 and not vm.writes
            stuck_cases+=1
        for fc03,tm,ie in product((0,0x60,255),range(256),(0,128)):
            vm=VM(c,x={0xfc03:fc03},d={0x89:tm,0xa8:ie})
            assert vm.run(init)==("ret",0xa7e8 if name=="W1b0" else 0x26ab)
            assert vm.get(0x89)==((tm&15)|32)
            assert vm.get(0x8d)==(0xea if name=="W1b0" and fc03!=0x60 else 0xec)
            assert vm.get(0x98)==0x50 and vm.get(0x87)==0x80 and vm.bit(0x8e)==1 and vm.get(0xa8)==ie
            init_cases+=1
    # W2 byte primitives: ready already asserted, then status cleared before write.
    for entry,v,scon,ie in product((0xdcd9,0xdce4,0xdcef),range(256),(0,0x50,0xff),(0,128)):
        vm=Serial(w,d={7:v,0x98:scon,0xa8:ie},pre_ready=True)
        assert vm.run(entry)==("ret",entry+10)
        assert vm.tx==[v] and vm.irq_during==[ie>>7] and vm.get(0xa8)==ie
        assert VM.get(vm,0x98)==(scon&0xfd)
        w2_cases+=1
    for entry in (0xdcd9,0xdce4,0xdcef):
        vm=Serial(w,d={7:0x41,0x98:0x50},stuck=True)
        try:vm.run(entry,limit=300)
        except ValueError as exc:assert str(exc).startswith("limit ")
        else:raise AssertionError("unexpected W2 return")
        assert not vm.tx;stuck_cases+=1
    # MFG resources and DLL metadata, no utility execution.
    mfg={};dll=None
    with tempfile.TemporaryDirectory() as td:
        for version,p in zip(MP,(a.mp_old,a.mp_new)):
            assert sha(p.read_bytes())==MP[version]
            with zipfile.ZipFile(p) as z:
                assert z.testzip() is None
                n=next(n for n in z.namelist() if n.lower().endswith(".exe"))
                exe=Path(td)/("mptool-"+version+".exe");exe.write_bytes(z.read(n))
                mfg[version]=pe_resources(exe)
                if version=="1.16.16.5":
                    n=next(n for n in z.namelist() if n.lower().endswith("jmfwupdatedll.dll"))
                    f=Path(td)/"vendor.dll";f.write_bytes(z.read(n))
                    assert sha(f.read_bytes())=="1d63cc6b5495799f19e579b69f690df4864258fda38e6bc1c73ddbe5fe6daccc"
                    pe=subprocess.check_output(["objdump","-p",str(f)],text=True)
                    assert "JM_GetRegister" in pe and "00003ec0 Export RVA" in pe
                    d=subprocess.check_output(["objdump","-d","--start-address=0x10003ec0","--stop-address=0x10003ec5",str(f)],text=True)
                    assert "jmp" in d and "0x1001ea00" in d
                    dll={"sha256":sha(f.read_bytes()),"export":"JM_GetRegister","RVA":"00003EC0","body_VA":"1001EA00"}
    assert mfg["1.16.14.34"]==mfg["1.16.16.5"] and len(mfg["1.16.14.34"])==6
    assert all(len(v["sc50_raw"])==len(v["tx_poll_raw"])==1 for v in mfg["1.16.14.34"].values())
    result={"baseline_sha256":BASE,"catalog":catalog,"mfg":mfg,"dll":dll,
       "w1_string_cases":w1_cases,"w1_init_cases":init_cases,"w2_byte_cases":w2_cases,"bounded_nonprogress_cases":stuck_cases,
       "total":w1_cases+init_cases+w2_cases+stuck_cases,
       "scope":"raw candidate index plus bounded original CPU fragments; synthetic readiness, no actual UART, device I/O, pin mux or ROM proof"}
    a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:v for k,v in result.items() if k not in ("catalog","mfg")},sort_keys=True))
if __name__=="__main__":main()
