#!/usr/bin/env python3
"""Independent W1b0 RAID fragment oracle. Private traces only, no hardware."""
import argparse,hashlib,json,re
from itertools import product
from pathlib import Path
from collections import Counter
SHA="1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac"
SEEDS=(0,1,0x35,255)
def need(x,msg):
    if not x:raise ValueError(msg)
def fixture(kind,i,k,seed,tail):
    if kind==0:
        dst=0xe5a4+60*k
        x={0xec81:255,0xec18:0,0xec19:0,0xeb3d+i:k,0xeae4+i:seed%3}
        x.update({dst+j:0x55 for j in range(60)})
        x.update({0xc800+j:0 if seed==0 else 65 if seed==1 else 0 if j%7==6 else 65+(j+seed)%26 for j in range(123)})
        x.update({0xc900+j:(j*17+seed)&255 for j in range(20)})
    else:
        x={0xf781:0,0xe78c:0x25,0xfc84:0x55,0xfc85:0xaa}
        x.update({0xeab8+4*i+j:255 if seed==255 else (seed+j*31)&255 for j in range(4)})
    return x
def oracle(kind,i,k,seed,tail,x):
    want=[]
    def w(a,v):want.append((a,v));x[a]=v
    if kind==0:
        dst=0xe5a4+60*k
        w(0xec81,i);w(0xec18,0xe5);w(0xec19,0xa4);w(0xec19,dst&255);w(0xec18,dst>>8)
        for j in range(60):w(dst+j,32 if j<40 else seed^0xa5)
        pos=used=0
        while used<40:
            v=x[0xc800+pos];pos+=1
            if not v:
                if pos>1:w(dst+(used^1),32);used+=1
                break
            w(dst+(used^1),v);used+=1
        for field in range(3):
            while pos<123:
                v=x[0xc800+pos];pos+=1
                if not v:break
                if field==seed%3 and used<40:w(dst+(used^1),v);used+=1
            if field==seed%3:break
        if tail:
            for j in range(20):w(dst+40+j,x[0xc900+j])
    else:
        w(0xf781,1);w(0xe78c,0x25|seed);w(0xfc84,64);w(0xfc85,0)
        a=0xeab8+4*i;v=(int.from_bytes(bytes(x[a+j] for j in range(4)),"big")+1)&0xffffffff
        for j,b in enumerate(v.to_bytes(4,"big")):w(a+j,b)
    return want,x
def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("code",type=Path);a.add_argument("trace",type=Path);a.add_argument("out",type=Path);o=a.parse_args()
    code=o.code.read_bytes();need(len(code)==44540 and hashlib.sha256(code).hexdigest()==SHA,"baseline")
    rows=o.trace.read_text().splitlines()
    cases=[(0,b,s,i,k,v,t) for b,s,i,k,v,t in product(range(4),(0x5f,0xa0),range(3),(0,5),SEEDS,range(2))]
    cases +=[(1,b,s,i,k,v,0) for b,s,i,k,v in product(range(4),(0x5f,0xa0),range(3),range(8),SEEDS)]
    need(len(rows)==len(cases)==1152,"inventory")
    summary={}
    for row,case in zip(rows,cases):
        z=row.split("\t");need(len(z)==19 and tuple(map(int,z[:7]))==case,"row identity")
        kind,bank,sp,i,k,seed,tail=case
        x=fixture(kind,i,k,seed,tail);want,final=oracle(kind,i,k,seed,tail,x.copy())
        actual=[];rd=0
        for event in z[17].split(","):
            if not event:continue
            m=re.fullmatch(r"([RW])([0-9A-F]{4}):([0-9A-F]{2})",event);need(m is not None,"event syntax")
            op,ad,v=m.groups();ad=int(ad,16);v=int(v,16);need(ad in x,"unmodeled memory")
            if op=="R":need(x[ad]==v,"read consistency");rd+=1
            else:actual.append((ad,v));x[ad]=v
        need(actual==want and x==final,"independent ordered write oracle")
        observed={int(k,16):int(v,16) for item in z[16].split(",") if item for k,v in [item.split(":")]}
        need(observed==final,"final memory")
        need(int(z[8])-sp==(6 if kind==0 else 4),"peak stack")
        if kind==1:
            dst=(0xde00+512*i+64*k)|1
            need(int(z[13],16)|(int(z[14],16)<<8)==dst,"FE:FF")
            need(int(z[12],16)==0xeabb+4*i,"final DPTR")
        ram=bytes.fromhex(z[15]);need(len(ram)==256,"IRAM")
        initial=bytearray((j*17+seed)&255 for j in range(256))
        if kind==0:
            for ad,v in ((0x29,i),(0x43,0xc8),(0x44,0),(0x46,0xc9),(0x47,0)):initial[ad]=v
        diff={j for j in range(256) if ram[j]!=initial[j]}
        record=summary.setdefault(kind,{"cases":0,"steps":0,"reads":0,"writes":0,"changed_iram":set(),"callees":set(),"peak_delta":set()})
        record["cases"]+=1;record["steps"]+=int(z[7]);record["reads"]+=rd;record["writes"]+=len(actual)
        record["changed_iram"].update(diff);record["callees"].update(v for v in z[18].split(",") if v);record["peak_delta"].add(int(z[8])-sp)
    for r in summary.values():
        for k in ("changed_iram","callees","peak_delta"):r[k]=sorted(r[k])
    report={"baseline":SHA,"trace_sha256":hashlib.sha256(o.trace.read_bytes()).hexdigest(),"scope":"bounded W1b0 synthetic SFR/XDATA fixtures; independent ordered writes and read consistency; changed IRAM observed not general preservation proof; no physical semantics", "descriptor_4330_to_4339":summary[0],"transfer_72c6_to_72fa":summary[1]}
    with o.out.open("x") as f:json.dump(report,f,indent=2,sort_keys=True);f.write("\n")
    print("RAID_ORACLE_PASS cases=1152 writes="+str(sum(r["writes"] for r in summary.values()))+" reads="+str(sum(r["reads"] for r in summary.values())))
    print(json.dumps(report,sort_keys=True))
if __name__=="__main__":main()
