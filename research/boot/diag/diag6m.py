#!/usr/bin/env python3
"""Original W2 sense generation and response staging. Offline only."""
import argparse,hashlib,itertools,json,sys
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(root,backup):
    for sub in ('phase2','phase10','research/tools'):sys.path.insert(0,str(root/sub))
    from audit import load
    import vm_w1
    assert sha(backup.read_bytes())=='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
    raw=load(backup);assert len(raw)==524288 and sha(raw)==BASE
    w=raw[0x10000:0x1df65];assert w==raw[0x30000:0x3df65]
    assert sha(Path(vm_w1.__file__).read_bytes())=='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'
    VM=vm_w1.VM
    counts=dict(fixed_sense=0,status_header=0,alternate_header=0,request_sense=0,request_reject=0,transport=0,status_registration=0)
    def data(ctx,k):
        info=bytes((17*i+k+ctx)&255 for i in range(8))
        return {0x3488+ctx:k,**{0x4c0b+i:b for i,b in enumerate(info)}}
    def expected(ctx,k):
        b=bytearray(128);b[0]=0x70;b[7]=10
        for i,p in enumerate((2,12,13)):b[p]=w[0x5beb+i+(k*3&255)]
        info=bytes((17*i+k+ctx)&255 for i in range(8));b[3:7]=info[:4];b[8:12]=info[4:];return bytes(b)
    def read(v,p,n):return bytes(v.x.get(p+i,0) for i in range(n))
    for ctx,k in itertools.product((0,7,14,15,255),range(256)):
        x=data(ctx,k);d={0x40:ctx,0xa8:0x95,0x99:0x5a}
        want=expected(ctx,k);v=VM(w,x=x,d=d);assert v.run(0x74fd)==('ret',0x75ae)
        assert read(v,0x3a00,128)==want and read(v,0x341c,2)==b'\0\x12' and v.get(0xa8)==0x95 and v.get(0x99)==0x5a
        assert all(v.x[a]==b for a,b in x.items());counts['fixed_sense']+=1
        tag=bytes((k,k^255));v=VM(w,x={**x,0x35d1:tag[0],0x35d2:tag[1]},d={**d,0x42:k&1})
        assert v.run(0xa001)[0]=='ret';header=bytearray(16);header[0]=3;header[2:4]=tag;header[6]=2 if k&1 else 0;header[15]=18 if k else 0
        assert read(v,0x4b10,16)==header and v.get(0xa8)==0x95
        if k:assert read(v,0x4b20,48)==want[:48]
        else:assert not any(0x4b20<=a<0x4b50 for a,b in v.writes)
        counts['status_header']+=1
        # Alternative response: explicit descriptor pointer and status, stop before E8 guard.
        v=VM(w,x={**x,0x3fe0:0x41,0x3fe1:0,0x4102:tag[0],0x4103:tag[1],0x3fd0:k^0x55},d=d)
        assert v.run(0x5618,stop=0x56c3)==('stop',0x56c3)
        assert read(v,0x3524,2)==tag and v.x[0x3521]==k and v.x[0x3522]==3 and v.x[0x3528]==2 and v.x[0x3531]==18 and v.x[0x3532]==k^0x55 and v.x[0x3539]==10
        assert bytes(v.x[a] for a in (0x3534,0x353e,0x353f))==w[0x5beb+3*k:0x5bee+3*k];counts['alternate_header']+=1
        # Explicit CCAC ownership and error status, including zero path.
        v=VM(w,x=x,d={**d,7:k,0x41:0x55,0x42:0xaa});assert v.run(0xccac)==('ret',0xccc9)
        assert v.writes==([(0x3488+ctx,k)] if ctx<15 else [])
        assert (v.get(0x41),v.get(0x42))==((3,1) if k else (0x55,0xaa));counts['status_registration']+=1
    for n,k,ctx in itertools.product(range(256),(0,1,86,255),(0,14)):
        v=VM(w,x={**data(ctx,k),0x35e0:0,0x35e3:n,0x35e4:0},d={0x40:ctx,0xa8:0x95})
        assert v.run(0xb660)==('ret',0xb693);assert read(v,0x3a00,128)==expected(ctx,k) and read(v,0x341c,2)==bytes([0,min(18,n)]) and v.get(0x41)==4;counts['request_sense']+=1
    for field,k,ctx in itertools.product((0x35e0,0x35e4),range(1,256),(0,14,15)):
        v=VM(w,x={field:k},d={0x40:ctx,0x41:0x55,0x42:0xaa});assert v.run(0xb660)[0]=='ret';assert v.writes==([(0x3488+ctx,4)] if ctx<15 else []) and (v.get(0x41),v.get(0x42))==(3,1);counts['request_reject']+=1
    for k,ctx,mode,ea in itertools.product((1,2,85,86,94,255),(0,14,15),(0,1),(0,128)):
        tag=bytes([0x12,0x34]);v=VM(w,x={**data(ctx,k),0x35d1:tag[0],0x35d2:tag[1]},d={0x40:ctx,0x42:1,0xa8:ea|0x15},bits={0:mode});assert v.run(0xa001)[0]=='ret'
        header=read(v,0x4b10,16);assert v.run(0x935f)==('ret',0xccc9)
        assert v.get(0xa8)==ea|0x15 and v.x[0x3488+ctx]==(0 if ctx<15 else k)
        if mode:assert read(v,0x7028,2)==b'\x22\0' and read(v,0x5061,2)==b'\x22\0' and v.x[0x7026]==2
        else:assert v.x[0x0068]==34 and v.x[0x006b]==0 and read(v,0x1480,36)==header+expected(ctx,k)[:20]
        counts['transport']+=1
    # Compare address equations independently; don't publish raw table/code bytes.
    differing=[k for k in range(256) if 0x5beb+(k*3&255)!=0x5beb+3*k]
    assert differing==list(range(86,256))
    return {'baseline_sha256':BASE,'cases':counts,'total':sum(counts.values()),'address_divergence':{'first_index':86,'indices':len(differing),'fixed_sense':'5BEB+i+((3*k)&255)','alternate':'5BEB+i+3*k'},'scope':'offline original local response paths; synthetic state, no physical USB or validity proof of arbitrary error indices'}
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(n,type=Path) for n in ('root','backup','output')];a=p.parse_args();r=run(a.root,a.backup);a.output.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(r)
