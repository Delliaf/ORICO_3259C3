#!/usr/bin/env python3
"""Offline W01 Phase22A1: compare handshake-related signatures and bounded W1 behavior."""
import argparse, hashlib, json, re
from pathlib import Path
from audit import load, dec
from window1_codec import transform, verify_inner
from donor_diff import load as load_donors
from vm_w1 import VM

BASE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
ZIP="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
def sha(b): return hashlib.sha256(b).hexdigest()
def hits(c, pat):
    return [m.start() for m in re.finditer(pat,c,re.S)]
def hx(i): return f"{i:04X}"
def anchor(c):
    # Candidate instruction sequences, not reachability proofs.
    emit=hits(c,rb'\x90..\x74\x25\xf0\xa3\x74\x03\xf0\xa3\x74\x7b\xf0\xa3\x74\x19\xf0')
    check=hits(c,rb'\xb4\x19.\x90..\xe0\xb4\x7b.\x90..\xe0\xb4\x05.\x90..\xe0\x64\x62')
    return {"emit":[hx(p) for p in emit],"compare":[hx(p) for p in check]}
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("baseline",type=Path);ap.add_argument("donor",type=Path);ap.add_argument("output",type=Path)
    args=ap.parse_args()
    assert sha(args.baseline.read_bytes())==ZIP
    raw=load(args.baseline);assert len(raw)==524288 and sha(raw)==BASE
    codes={}
    for b in (0,0x20000):
        enc=raw[b+0x1000:b+0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
        c=transform(enc);assert verify_inner(c) and transform(c)==enc
        codes["targetW1b"+str(b//0x20000)]=c[:-4]
    codes["targetW2"]=raw[0x10000:0x1df65];assert codes["targetW2"]==raw[0x30000:0x3df65]
    for v,(_,w1,w2) in load_donors(args.donor).items():
        codes[v+"W1"]=w1;codes[v+"W2"]=w2
    table={k:anchor(c) for k,c in sorted(codes.items())}
    assert table["targetW1b0"]=={"emit":["7BE5"],"compare":["6D9E"]}
    assert all(not x["emit"] and not x["compare"] for k,x in table.items() if k.endswith("W2") or k=="targetW1b1")
    assert all(len(x["emit"])==len(x["compare"])==1 for k,x in table.items() if k.endswith("W1"))
    c=codes["targetW1b0"]
    # Record the observed callback pair assignments, not physical SFR semantics.
    callbacks=hits(c,rb'\x75\xb3\x7b\x75\xb2\x8a')
    assert callbacks==[0x985,0x1745]
    # Compare exact four-byte predicate with all single-byte substitutions.
    expected=bytes.fromhex("62057b19")
    vectors=[expected]+[expected[:i]+bytes([v])+expected[i+1:] for i in range(4) for v in range(256) if v!=expected[i]]
    cases=0
    for b in vectors:
        for psw in (0,8,16,24):
            vm=VM(c,x={0xd400+i:v for i,v in enumerate(b)},d={0xd0:psw,0xfe:0xa5})
            assert vm.run(0x6d9a,stop=0x6dc7)==("stop",0x6dc7)
            assert vm.get(0x2a)==int(b!=expected)
            assert vm.writes==([] if b==expected else [(0xfc84,3),(0xfc85,2)])
            assert vm.get(0xfe)==(0xa5 if b==expected else 0)
            cases+=1
    # F2 is a synthetic constant-read register here, NOT a CRC hardware model.
    transfer=0
    for status in (0,1,255):
        for v in range(256):
            vm=VM(c,x={0xf74c+i:v for i in range(4)},d={0xb9:status})
            assert vm.run(0x7be5,stop=0x7c1e)==("stop",0x7c1e)
            expect=[(0xd5b0+i,x) for i,x in enumerate(bytes.fromhex("25037b19"))]
            if status==0:expect.append((0xfcf7,0x81))
            expect.extend((0xd5b4+i,v) for i in range(4))
            assert vm.writes==expect and vm.reads==list(range(0xf74c,0xf750))
            assert vm.get(0x29)==4
            transfer+=1
    result={"baseline_sha256":BASE,"anchors":table,"callback_assignments":[hx(p) for p in callbacks],
      "single_byte_mutation_and_bank_cases":cases,"constant_F2_transfer_cases":transfer,
      "scope":"signature scan, bounded W1 VM, no physical SFR model or proven receiver, no I/O"}
    args.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
