#!/usr/bin/env python3
"""Offline W2 DF register-read handler; synthetic RAM only, no device I/O."""
import argparse, hashlib, itertools, json, sys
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
    src=Path(vm_w1.__file__).read_bytes();assert sha(src)=='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'
    s=src.decode(); anchor='            elif op==0x54:self.a &= b()';assert s.count(anchor)==1
    s=s.replace(anchor,anchor+'\n            elif op==0xc5:a=b();v=self.get(a);self.put(a,self.a);self.a=v\n            elif op==0x73:p=(self.a+self.dp)&65535')
    anchor='                if t not in stub:self.ret.append(p);p=t';assert s.count(anchor)==1
    s=s.replace(anchor,'                if t==0x5a93:self.stack.extend((p&255,p>>8));p=t\n                elif t not in stub:self.ret.append(p);p=t')
    ns={};exec(compile(s,'<local-vm>','exec'),ns);VM=ns['VM']
    # Verify actual table, not a stubbed dispatcher. DF destination calls 0C69.
    table={};p=0x48f1
    while w[p:p+2]!=b'\0\0':
        target=int.from_bytes(w[p:p+2],'big');key=w[p+2];assert key not in table;table[key]=target;p+=3
    assert table[0xdf]==0x49e4 and w[0x49e4:0x49e7]==bytes.fromhex('120c69')
    assert w[0x48ea:0x48f1]==bytes.fromhex('9035dfe0125a93')
    counts={'dispatch':0,'read':0,'length_edges':0,'guard':0}
    for key in range(256):
        v=VM(w,x={0x35df:key});target=table.get(key,int.from_bytes(w[p+2:p+4],'big'))
        assert v.run(0x48ea,stop=target)==('stop',target) and not v.stack;counts['dispatch']+=1
    # Synthetic decoded CDB fields only. No raw CDB or host/device operation.
    for sub,ea,n,seed in itertools.product((0x10,0x11),(0,128),(1,2,3,4,16,64,255),range(256)):
        addr=0xc000+seed;data=[(seed+17*i)&255 for i in range(n)]
        x={0x3508:0,0x35df:0xdf,0x35e0:sub,0x35e2:0,0x35e3:n,0x35e5:addr>>8,0x35e6:addr&255,0x35e7:0,0x35ea:0xfd,**{addr+i:b for i,b in enumerate(data)}}
        v=VM(w,x=x,d={0xa8:ea,0x99:0x5a});assert v.run(0x48ea)[0]=='ret'
        assert v.x[0x3508]==1 and (v.x[0x342a],v.x[0x342b])==(0x48,0xea) and v.get(0x54)==0x5d and v.get(0x55)==0xb6
        v.writes.clear();v.reads.clear();v.calls.clear();assert v.run(0x48ea)[0]=='ret'
        assert v.writes==[(0x3508,2)]+[(0x3a00+i,b) for i,b in enumerate(data)]+[(0x341c,0),(0x341d,n)]
        assert v.reads.count(addr)==1 and all(a in v.reads for a in range(addr,addr+n)) and v.get(0xa8)==ea and v.get(0x99)==0x5a and v.get(0x41)==4 and not v.stack
        counts['read']+=1
    # Length is split: low byte drives 8-bit loop; zero gives 256 iterations.
    for hi,lo in itertools.product((0,1,255),(0,1,255)):
        addr=0xc800;n=lo or 256;data=[i&255 for i in range(n)]
        v=VM(w,x={0x3508:1,0x35df:0xdf,0x35e2:hi,0x35e3:lo,0x35e5:addr>>8,0x35e6:addr&255,0x35e7:0,0x35ea:0xfd,**{addr+i:b for i,b in enumerate(data)}})
        assert v.run(0x48ea)[0]=='ret' and v.writes==[(0x3508,2)]+[(0x3a00+i,b) for i,b in enumerate(data)]+[(0x341c,hi),(0x341d,lo)];counts['length_edges']+=1
    # Known exception at small length. Stop BEFORE error handler, never emulate physical MMIO.
    for n in range(4):
        v=VM(w,x={0x3508:1,0x35df:0xdf,0x35e3:n,0x35e5:0x72,0x35e6:0x0b,0x35ea:0xfd});assert v.run(0x48ea,stop=0x0f8e)==('stop',0x0f8e) and v.writes==[(0x3508,2)];counts['guard']+=1
    return {'baseline_sha256':BASE,'cases':counts,'total':sum(counts.values()),'dispatch_entries':len(table),'df_target':'49E4','handler':'0C69','read_stage':'0CE9','copy':'AB00','scope':'original W2 local dispatcher and staged read with synthetic XDATA, no USB transport or hardware side effects'}
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(n,type=Path) for n in ('root','backup','output')];a=p.parse_args();r=run(a.root,a.backup);a.output.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(r)
