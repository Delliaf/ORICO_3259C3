#!/usr/bin/env python3
"""Index ordinary and separately bounded ABI exports, without merging their semantics.
Private owner-local outputs only. Cross-entry analysis is structural, not a proof of tail calls.
"""
import argparse
import csv
import hashlib
from collections import Counter,defaultdict
from pathlib import Path
import pcode_flow as p
from w2_function_plan import SHA

def read(path):
    with path.open() as f:return list(csv.DictReader(f,delimiter="\t"))
def need(x,msg):
    if not x:raise ValueError(msg)

def classify(code,g):
    _,_,_,ops,edges,_=g
    entries={t for es in edges.values() for t,k in es if k=="call"}
    out=[]
    for pc,es in sorted(edges.items()):
        for t,k in es:
            if k not in ("fall","branch") or t not in entries or pc==t:continue
            if k=="fall":kind="fallthrough-entry"
            elif len(es)==1 and (code[pc] in (0x02,0x80) or code[pc]&31==1):kind="direct-jump-entry"
            else:kind="conditional-or-multi-edge"
            out.append((pc,t,kind))
    return out

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("code",type=Path);a.add_argument("pcode",type=Path);a.add_argument("ordinary",type=Path);a.add_argument("bounded",type=Path);a.add_argument("out",type=Path);o=a.parse_args()
    code=o.code.read_bytes();need(len(code)==0xdf65 and hashlib.sha256(code).hexdigest()==SHA,"baseline")
    g=p.load(o.pcode,code)
    ordinary=read(o.ordinary/"functions.tsv");bounded=read(o.bounded/"functions.tsv")
    expected={"59F7":("jm_typed_read_b0",3),"5A10":("jm_typed_write_b0",5),"AB00":("jm_copy_xdata_b0",5),"AB1C":("jm_copy_code_b0",5)}
    by={}
    for r in bounded:
        t=r["entry"];need(t in expected and t not in by,"bounded entry")
        name,n=expected[t];need(r["name"]==name and int(r["params"])==n,"bounded signature")
        f=o.bounded/(name+".c");need(f.is_file() and "bank0 entry assumed" in f.read_text().splitlines()[0],"bounded warning")
        by[t]=(f,n)
    need(set(by)==set(expected),"bounded inventory")
    o.out.mkdir(mode=0o700,exist_ok=False)
    seen=set();linked=0
    with (o.out/"variants.tsv").open("w") as f:
        w=csv.writer(f,delimiter="\t",lineterminator="\n")
        w.writerow(["entry","ordinary_C","ordinary_ABI","bounded_C","bounded_precondition","bounded_params"])
        for r in ordinary:
            t=r["entry"];need(t not in seen and int(t,16) in g[3],"entry");seen.add(t)
            cfile=o.ordinary/"c"/(t+"_"+r["name"]+".c")
            need(r["default_abi_unverified"]=="true","default ABI flag")
            if r["status"]=="completed":need(cfile.is_file(),"ordinary C")
            else:cfile=None
            b=by.get(t)
            if b:linked+=1
            w.writerow([t,str(cfile) if cfile else "","unverified",str(b[0]) if b else "","PSW bank0; bounded helper only" if b else "",b[1] if b else ""])
    need(linked==4,"missing bounded counterpart")
    rows=classify(code,g)
    with (o.out/"cross-entry-kinds.tsv").open("w") as f:
        w=csv.writer(f,delimiter="\t",lineterminator="\n");w.writerow(["source","target","candidate_kind"])
        for pc,t,k in rows:w.writerow([f"{pc:04X}",f"{t:04X}",k])
    print("W2_EXPORT_INDEX_PASS ordinary="+str(len(seen))+" bounded="+str(linked)+" cross_entries="+str(len(rows))+" kinds="+str(dict(Counter(k for _,_,k in rows))))
if __name__=="__main__":main()
