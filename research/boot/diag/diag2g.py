#!/usr/bin/env python3
"""Original clock-labelled logger and secondary register stream; offline only."""
import argparse, hashlib, itertools, json, sys
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(root,backup):
    for sub in ('phase2','phase10','research/tools'):sys.path.insert(0,str(root/sub))
    from audit import load,dec
    from window1_codec import transform,verify_inner
    from diag_uart import Serial,VM
    assert sha(Path(__file__).with_name('diag_uart.py').read_bytes())=='97a69e66fb49014dfbc12923d6b89f7c5341ab2b12923a7605ea386a9e35e272'
    assert sha(backup.read_bytes())=='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
    raw=load(backup);assert len(raw)==524288 and sha(raw)==BASE
    counts=dict(clock_output=0,secondary_stream=0,alternate_flag=0);refs={};codes=[]
    for bank,base in enumerate((0,0x20000)):
        enc=raw[base+0x1000:base+0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3];d=transform(enc);assert verify_inner(d) and transform(d)==enc;c=d[:-4];codes.append(c)
        entry,ptr,gate,ret=(0x93ed,0x9741,0xe7e4,0x9437) if bank==0 else (0x1d5b,0x1a81,0xd265,0x1da5)
        assert c[ptr:ptr+6]==b'\nclk=\0';rows={};cursor=0
        for line in (root/f'phase13/out/bank{bank}_lossless_LOCAL.jsonl').read_text().splitlines():
            j=json.loads(line);p=j['offset'];b=bytes.fromhex(j['bytes']);assert p==cursor and d[p:p+len(b)]==b;cursor+=len(b)
            if j['kind'] in ('candidate-code','orphan-code','isolated-ret'):
                n,s,t=dec(d,p);assert n==len(b) and s==j['instruction_or_note'];rows[p]=(n,s,t)
        assert cursor==len(d) and len(rows)==(20911 if bank==0 else 4270)
        direct=[f'{p:04X}' for p,(_,_,t) in sorted(rows.items()) if t==entry];assert not direct
        anchors=[f'{p:04X}' for p in sorted(rows) if c[p]==0x90 and 0xfce0<=int.from_bytes(c[p+1:p+3],'big')<=0xfce7]
        refs[f'W1b{bank}']={'entry':f'{entry:04X}','direct_transfers':direct,'literal_dptr_anchors':anchors}
        for seed,ea,g in itertools.product(range(256),(0,128),(0,1,255)):
            vals=[(seed+17*i)&255 for i in range(7)];x={gate:g,0xfce7:seed,**dict(zip(range(0xfce0,0xfce7),vals))}
            v=Serial(c,x=x,d={0xa8:ea|0x15,0xd0:8*(seed%4)},delay=seed%2);assert v.run(entry)==('ret',ret)
            want=b'\n\rclk='+bytes(''.join(f'{b:02X}' for b in vals[::-1]),'ascii')
            assert bytes(v.tx)==(b'' if g else want) and v.get(0xa8)==ea|0x15 and not any(v.irq_during)
            assert v.writes==[(0xfce7,1),(0xfce7,0)] and v.reads==[gate]+[a for i in range(6,-1,-1) for a in (0xfce0+i,gate)]
            assert all(v.x[a]==x[a] for a in range(0xfce0,0xfce7));counts['clock_output']+=1
    class Direct(VM):
        def __init__(self,*a,**kw):self.direct=[];super().__init__(*a,**kw)
        def put(self,a,v):
            if a in (0xf1,0x8f,0xf2):self.direct.append((a,v&255))
            super().put(a,v)
    for seed in range(256):
        vals=[(seed+17*i)&255 for i in range(7)];x={0xfce7:seed,**dict(zip(range(0xfce0,0xfce7),vals))}
        v=Direct(codes[1],x=x,d={0xa8:0x95,0x3f:seed});assert v.run(0x1859,stop=0x187b)==('stop',0x187b)
        assert v.direct==[(0xf1,0x82),(0x8f,3)]+[(0xf2,b) for b in vals] and v.reads==list(range(0xfce0,0xfce7)) and v.writes==[(0xfce7,1),(0xfce7,0)] and v.get(0x3f)==7 and v.get(0xa8)==0x95
        counts['secondary_stream']+=1
        v=VM(codes[1],x={0xfce7:seed});assert v.run(0x1692,stop=0x1698)==('stop',0x1698) and v.writes==[(0xfce7,0x80)] and not v.reads;counts['alternate_flag']+=1
    return {'baseline_sha256':BASE,'cases':counts,'total':sum(counts.values()),'refs':refs,'scope':'bounded original entries, synthetic values; no peripheral semantics, live access or clock rate proof'}
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(n,type=Path) for n in ('root','backup','output')];a=p.parse_args();r=run(a.root,a.backup);a.output.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(r)
