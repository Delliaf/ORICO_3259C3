#!/usr/bin/env python3
"""Phase22A2: independently compare bounded W1 dispatch and configuration decisions.
Never performs disk/USB I/O; no proprietary image output."""
import argparse, ctypes as C, hashlib, json, re, subprocess, tempfile
from pathlib import Path
from itertools import product
from audit import load, dec
from window1_codec import transform, verify_inner
from donor_diff import load as donors
from vm_w1 import VM

BASE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
ZIP="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
def sha(b): return hashlib.sha256(b).hexdigest()
def hx(i): return f"{i:04X}"
def parse_table(c, call):
    assert c[call:call+3]==bytes.fromhex("127ce6")
    p=call+3; entries=[]
    while c[p:p+2]!=b'\0\0':
        target=int.from_bytes(c[p:p+2],"big")
        assert 0<target<len(c)
        entries.append((c[p+2],target));p+=3
        assert len(entries)<=256
    assert len({k for k,_ in entries})==len(entries)
    return entries,int.from_bytes(c[p+2:p+4],"big"),p+4
def original_switch(c, call, key, bank):
    # Minimal independent opcode executor of the original helper. Model stack and
    # register bank alias explicitly, no guessed data bus or physical bank mapping.
    ram=bytearray(256); sp=0x40; a=key; dptr=0
    return_pc=call+3
    for v in (return_pc&255,return_pc>>8):
        sp+=1;ram[sp]=v
    p=0x7ce6; rb=bank*8
    for steps in range(4000):
        op=c[p];p+=1
        if op==0xd0:
            dst=c[p];p+=1;v=ram[sp];sp-=1
            if dst==0x82:dptr=(dptr&0xff00)|v
            elif dst==0x83:dptr=(dptr&255)|(v<<8)
            else:raise AssertionError(dst)
        elif op==0xf8:ram[rb]=a
        elif op==0xe4:a=0
        elif op==0x93:a=c[(dptr+a)&65535]
        elif op==0x74:a=c[p];p+=1
        elif op==0xa3:dptr=(dptr+1)&65535
        elif op==0x68:a^=ram[rb]
        elif op in (0x60,0x70,0x80):
            rel=c[p];p+=1
            if op==0x80 or (op==0x60 and not a) or (op==0x70 and a):
                p=(p+(rel if rel<128 else rel-256))&65535
        elif op==0xf5:
            assert c[p]==0x82;p+=1;dptr=(dptr&0xff00)|a
        elif op==0x88:
            assert c[p]==0x83;p+=1;dptr=(dptr&255)|(ram[rb]<<8)
        elif op==0x73:
            assert sp==0x40 and a==0
            return (dptr+a)&65535,steps+1
        else:raise AssertionError((hex(p-1),hex(op)))
    raise AssertionError("instruction budget")
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("baseline",type=Path);ap.add_argument("donor",type=Path);ap.add_argument("output",type=Path)
    args=ap.parse_args()
    assert sha(args.baseline.read_bytes())==ZIP
    raw=load(args.baseline);assert len(raw)==524288 and sha(raw)==BASE
    enc=raw[0x1000:0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
    c=transform(enc);assert verify_inner(c) and transform(c)==enc;c=c[:-4]
    # Both original configurations and each complete donor image retain the second magic.
    cfg={}
    for v,img in [("target",raw)]+[(k,v[0]) for k,v in donors(args.donor).items()]:
        for off in (0x4d4,0x204d4):assert img[off:off+4]==bytes.fromhex("62057b19")
        for off in (0x5f8,0x205f8):assert img[off:off+4]==bytes.fromhex("197b0562")
        cfg[v]=["004D4","005F8","204D4","205F8"]
    with tempfile.TemporaryDirectory() as td:
        libpath=Path(td)/"test.so"
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC",str(Path(__file__).with_name("jm_dispatch22.c")),"-o",str(libpath)],check=True)
        lib=C.CDLL(str(libpath));u8=C.c_uint8;u16=C.c_uint16
        lib.jm_switch_select.argtypes=[u8,C.POINTER(u8),C.POINTER(u16),C.c_size_t,u16];lib.jm_switch_select.restype=u16
        lib.jm_write_gate.argtypes=[u8]*3;lib.jm_write_gate.restype=u16
        lib.jm_config_gate.argtypes=[u8,C.POINTER(u8),u8,u8];lib.jm_config_gate.restype=u8
        lib.jm_next_write.argtypes=[u8]*6;lib.jm_next_write.restype=u16
        calls=[m.start() for m in re.finditer(rb'\x12\x7c\xe6',c)]
        assert calls==[0xdb4,0xe07,0x1093,0x1643,0x474e,0x89d2]
        tables=[];switch_cases=steps=0
        for call in calls:
            entries,default,end=parse_table(c,call)
            keys=(u8*len(entries))(*(k for k,t in entries))
            dest=(u16*len(entries))(*(t for k,t in entries))
            for bank,key in product(range(4),range(256)):
                actual,n=original_switch(c,call,key,bank)
                assert actual==lib.jm_switch_select(key,keys,dest,len(entries),default)
                switch_cases+=1;steps+=n
            tables.append({"call":hx(call),"records":len(entries),"end":hx(end),"default":hx(default),"targets":{f"{k:02X}":hx(t) for k,t in entries}})
        # 1722 enters only after ATA dispatch; test all byte opcodes, representative
        # sector-count low values and all high values (nonzero equivalence).
        gate_cases=0
        for lo,hi,op in product((0,1,2,255),(0,1,128,255),range(256)):
            expected=lib.jm_write_gate(lo,hi,op)
            vm=VM(c,x={0xf764:lo,0xf765:hi},d={0xba:op})
            # Accepted path stops at RET and rejects stop at 17F1.
            result=vm.run(0x1722,stop=0x17f1)
            if expected==0x7b8a:
                assert result==("ret",0x174b) and (vm.get(0xb3)<<8|vm.get(0xb2))==expected
                assert vm.writes==[(0xeb41,0x50)]
            else:assert result==("stop",0x17f1) and not vm.writes
            gate_cases+=1
        # Configuration precondition and all single-byte mutations; independent C decision.
        sig=bytes.fromhex("197b0562")
        vectors=[sig]+[sig[:i]+bytes([v])+sig[i+1:] for i in range(4) for v in range(256) if v!=sig[i]]
        cfg_cases=0
        for s in vectors:
            for enabled,actual,sel in product((0,1),(0,1,2,3,255),(0,1,2,3,255)):
                want=lib.jm_config_gate(enabled,(u8*4)(*s),actual,sel)
                vm=VM(c,x={0xe808:actual,0xfbff:sel,**{0xe9f8+i:v for i,v in enumerate(s)}},d={0xfe:enabled})
                end=0x62f1 if want else 0x635c
                assert vm.run(0x6294,stop=end)==("stop",end)
                assert vm.writes==[(0xfc84,0),(0xfc85,2),(0xe7ca,actual)]
                cfg_cases+=1
        # Next-state dispatch, representative bit combinations with every byte value
        # for EB41; use synthetic constant inputs. Error path stops BEFORE AD30.
        next_cases=0
        for a4,a9,flags,active,b9,stage in product((0,1),(0,1),range(256),(0,1),(0,1),(0,1)):
            want=lib.jm_next_write(a4,a9,flags,active,b9,stage)
            vm=VM(c,x={0xf7a4:a4,0xf7a9:a9,0xeb41:flags,0xe799:active,0xeb73:stage},d={0xb9:b9,0xb3:0x12,0xb2:0x34})
            result=vm.run(0x7b8a,stop=0xad30)
            if want==0xffff:assert result==("stop",0xad30)
            else:
                assert result==("ret",0x7c4d)
                assert (vm.get(0xb3)<<8|vm.get(0xb2))==(want or 0x1234)
                assert vm.writes[-1]==(0xf7d2,0xf0)
            next_cases+=1
    result={"baseline_sha256":BASE,"configuration_offsets":cfg,"switch_tables":tables,
            "switch_cases":switch_cases,"switch_instruction_steps":steps,
            "write_gate_cases":gate_cases,"config_gate_cases":cfg_cases,"next_state_cases":next_cases,
            "total":switch_cases+gate_cases+cfg_cases+next_cases,
            "scope":"original bounded instructions vs independent host C decisions; no physical bus, IRQ or durable write proof"}
    args.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:v for k,v in result.items() if k not in ("switch_tables","configuration_offsets")},sort_keys=True))
if __name__=="__main__":main()
