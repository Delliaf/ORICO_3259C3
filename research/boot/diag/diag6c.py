#!/usr/bin/env python3
"""Offline original W2 response scheduling; synthetic readiness, no device I/O."""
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
    src=Path(vm_w1.__file__).read_bytes();assert sha(src)=='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'
    a='            elif op==0x54:self.a &= b()';s=src.decode();assert s.count(a)==1
    s=s.replace(a,a+'\n            elif op==0xc5:a=b();v=self.get(a);self.put(a,self.a);self.a=v\n            elif op==0x73:p=(self.a+self.dp)&65535')
    ns={};exec(compile(s,'<local-vm>','exec'),ns);VM=ns['VM']
    class Ready(dict):
        def __init__(self,x,delay):super().__init__(x);self.delay=delay;self.armed=False;self.polls=0
        def __setitem__(self,k,v):
            super().__setitem__(k,v)
            if k==0x7026 and v==1:self.armed=True
        def get(self,k,d=0):
            if k==0x7026 and self.armed:
                self.polls+=1
                return int(self.polls<=self.delay)
            return super().get(k,d)
    counts={'dispatch':0,'ingress_ready':0,'staged_chain':0,'busy_guard':0,'poll_nonprogress':0}
    # Actual indirect jump tables; stop before destination body.
    for entry,table,default in ((0x7ffd,0x8014,0x807e),(0x9537,0x954e,0x9597)):
        for k in range(256):
            p=table+3*(k-4) if 4<=k<16 else default
            target=int.from_bytes(w[p+1:p+3],'big') if 4<=k<16 else default
            assert not 4<=k<16 or w[p]==2
            v=VM(w,d={0x41:k});assert v.run(entry,stop=target)==('stop',target);counts['dispatch']+=1
    # Original readiness tests before the dispatchers, not autonomous scheduling.
    for mode,b in itertools.product((0,1),range(256)):
        v=VM(w,x={0x50e5:b,0x006b:b},d={0x41:4},bits={0:mode});target=0x8069 if b&(1 if mode else 128) else 0x8089
        assert v.run(0x7ff5,stop=target)==('stop',target);counts['ingress_ready']+=1
    for b in range(256):
        v=VM(w,x={0x006b:b},d={0x41:4});target=0x958d if b&128 else 0x95a2
        assert v.run(0x9530,stop=target)==('stop',target);counts['ingress_ready']+=1
    for path,mode,flag,n,seed,delay in itertools.product((0,1),(0,1),(0,1),(1,2,7,16,64,255),(0,1,127,255),(0,1,3)):
        # Explicit scheduler entry at prior proven read body and subsequent ready dispatch.
        addr=0xc000+seed;data=[(seed+17*i)&255 for i in range(n)];meta=[0,0,seed,n^seed];tag=seed^0xa5
        x={0x35e5:addr>>8,0x35e6:addr&255,0x35e2:0,0x35e3:n,0x35d1:seed,0x35d2:tag,0x4b0c:255,0x50e5:1,0x006b:128,**{0x341e+i:b for i,b in enumerate(meta)},**{addr+i:b for i,b in enumerate(data)}}
        v=VM(w,x=x,d={0x99:0x5a,0xa8:128},bits={0:mode,2:flag});assert v.run(0x0d17)[0]=='ret';assert v.get(0x41)==4 and v.x[0x341c]==0 and v.x[0x341d]==n
        assert [v.x[0x3a00+i] for i in range(n)]==data
        v.writes.clear();v.reads.clear();assert v.run(0x7ff5 if path==0 else 0x9530)[0]=='ret';assert (v.get(0x5c),v.get(0x5d))==(0x9b,0x39)
        m=[0,0,0,n] if flag else meta;port=0x5040 if mode else 0x0100
        expected=([(0x341e+i,0) for i in range(4)]+[(0x341e+i,b) for i,b in enumerate(m)] if flag else [])+[(port+i,b) for i,b in enumerate((m[3],m[2],0,0))]+[(0x349b,m[3]),(0x349a,m[2]),(0x3499,0),(0x3498,0)]
        if path==0:expected += [(0x50ec,0)]+ ([(0x5078,tag),(0x5079,seed),(0x4b0d,0),(0x4b0e,255),(0x4b0c,0xfd)] if flag else [(0x5070,tag),(0x5071,seed),(0x4b0d,seed),(0x4b0e,tag),(0x4b0c,0xfb)])
        assert v.writes==expected,(path,mode,flag,n,seed,v.writes,expected)
        v.x=Ready(v.x,delay);v.writes.clear();v.reads.clear();assert v.run(0x9b39)[0]=='ret'
        expected=[(0x7020,0),(0x7021,0x3a),(0x7024,n),(0x7025,0)]+[(port+i,b) for i,b in enumerate((n,0,0,0))]+[(0x7022,0),(0x7023,0x58 if mode else 0x11),(0x5051 if mode else 0x007a,0x15 if mode else 0x80),(0x7026,1)]
        assert v.writes==expected and v.x.polls==delay+1 and (v.get(0x5c),v.get(0x5d))==(0xa5,0x8d)
        assert [v.x[0x3a00+i] for i in range(n)]==data and [v.x[addr+i] for i in range(n)]==data and v.get(0x99)==0x5a and v.get(0xa8)==128
        counts['staged_chain']+=1
    for mode,a,b,c in itertools.product((0,1),(0,1,254,255),(0,1,254,255),(0,1,254,255)):
        if not (a|b|c)&1:continue
        v=VM(w,x={0x7026:a,0x6387:b,0x714c:c},d={0x5c:0x9b,0x5d:0x39},bits={0:mode});assert v.run(0x9b39)[0]=='ret';assert v.writes==[] and (v.get(0x5c),v.get(0x5d))==(0x9b,0x39);counts['busy_guard']+=1
    for mode in (0,1):
        v=VM(w,x={0x341c:0,0x341d:1},d={0x5c:0x9b,0x5d:0x39},bits={0:mode})
        # Ordinary RAM model never clears start bit; bounded nonprogress is expected.
        try:v.run(0x9b39,limit=500)
        except ValueError as e:assert str(e) in ('limit 9b95','limit 9b98','limit 9b99')
        else:raise AssertionError('unexpected progress')
        assert v.x[0x7026]==1 and (v.get(0x5c),v.get(0x5d))==(0x9b,0x39);counts['poll_nonprogress']+=1
    return {'baseline_sha256':BASE,'cases':counts,'total':sum(counts.values()),'scope':'original W2 response stages, explicit scheduler and synthetic busy-bit clearing; no physical USB or device IO'}
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(n,type=Path) for n in ('root','backup','output')];a=p.parse_args();r=run(a.root,a.backup);a.output.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(r)
