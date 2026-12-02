#!/usr/bin/env python3
"""Original W2 status and ingress fragments, synthetic device state only."""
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
    ns={};exec(compile(src,'<local-vm>','exec'),ns);VM=ns['VM']
    class Drain(dict):
        def __init__(self,x,delay):super().__init__(x);self.delay=delay;self.polls=0
        def get(self,k,d=0):
            if k==0x50e2:
                self.polls+=1;return int(self.polls<=self.delay)
            return super().get(k,d)
    counts=dict(status=0,gate=0,cleanup=0,ingress=0,ingress_guard=0,fault=0,nonprogress=0)
    # Full good-status path, with explicit event-ready state and no sense data.
    for mode,f25,f02,status,tag,port,flag in itertools.product((0,1),(0,1),(0,1),(0,1),range(256),(0,7),(0,1)):
        x={0x50e5:1,0x006b:128,0x50e6:8,0x007b:1,0x35d1:tag,0x35d2:tag^255,0x3488:0,0x4b0c:255,0x0082:0xff,0x780d:port<<5,0x781b:0x20 if flag else 0x1f,0x41e3+port:0x55,0x780c:2 if flag else 0}
        v=VM(w,x=x,d={0x40:0,0x42:status,0x5c:0xa5,0x5d:0x8d,0xa8:128},bits={0:mode,0x25:f25,2:f02,0x26:1});assert v.run(0xa58d)[0]=='ret'
        header=[3,0,tag,tag^255,0,0,2 if status else 0,0,0,0,0,0,0,0,0,0]
        assert [v.x[0x4b10+i] for i in range(16)]==header,(mode,status,tag,v.x)
        assert (v.get(0x5c),v.get(0x5d),v.bit(0x26),v.x[0x4b0c])==(0xb9,0x74,0,0xfe)
        assert (v.x[0x780a],v.x[0x780b],v.x[0x41e3+port])==(tag^255,tag,0x54)
        assert v.x[0x78e0]==128 and v.x[0x780c]==0 and v.x[0x780d]==255 and v.x[0x780e]==255 and v.x[0x780f]==255 and v.x[0x7808]==31
        if mode:assert (v.x[0x7028],v.x[0x7029],v.x[0x5061],v.x[0x5062],v.x[0x7026])==(16,0,16,0,2)
        else:assert [v.x[0x1480+i] for i in range(16)]==header and v.x[0x0068]==16 and v.x[0x006b]==0
        assert (v.x.get(0x50ec),v.x[0x0082])==((4,255) if mode and not(f25 or f02) else (None,127) if not mode and not(f25 or f02) else (None,255))
        assert v.get(0xa8)==128;counts['status']+=1
    for mode,ready,second,a,b,c in itertools.product((0,1),(0,1),(0,1),(0,1),(0,1),(0,1)):
        if ready and second and not(a|b|c):continue
        v=VM(w,x={0x50e5:ready,0x006b:ready*128,0x50e6:8 if second else 9,0x007b:second,0x7026:a,0x6387:b,0x714c:c},d={0x5c:0xa5,0x5d:0x8d},bits={0:mode});assert v.run(0xa58d)[0]=='ret' and not v.writes and (v.get(0x5c),v.get(0x5d))==(0xa5,0x8d);counts['gate']+=1
    for mode,f02,ready,queue,delay,old in itertools.product((0,1),(0,1),(0,1),(0,1),(0,1,3),range(256)):
        v=VM(w,x={0x50e5:ready,0x006b:ready*128,0x78e0:queue,0x502f:old},d={0x5c:0xb9,0x5d:0x74},bits={0:mode,2:f02,0x23:1,0x24:1,0x26:1});v.x=Drain(v.x,delay);assert v.run(0xb974)[0]=='ret'
        expected=[]
        if ready:
            expected=[(0x3fcf,255),(0x4b0d,0),(0x4b0e,255)]
            assert (v.get(0x5c),v.get(0x5d),v.bit(0x20),v.bit(0x23),v.bit(0x24),v.bit(0x26))==(0x55,0x1c,queue,0,0,0)
            if not f02:expected += [(0x502f,old|128)]*delay if mode else [(0x008b,0)]*2
        else:assert (v.get(0x5c),v.get(0x5d))==(0xb9,0x74)
        assert v.writes==expected;counts['cleanup']+=1
    # Queue record ingress: validate all slots, stop before later context scheduling.
    for slot,seed,tag in itertools.product(range(32),range(256),(0,1)):
        rec=bytes((seed+17*i)&255 for i in range(32));x={0x78e2:1,0x3fad:0,0x3faf:slot,0x78e0:1,0x780c:0x21,0x78e5:0,**{0x3000+32*slot+i:b for i,b in enumerate(rec)}}
        # Two context metadata reads; use exact arithmetic including carry as encoded.
        a=(2*slot)&255; m1=0x4100+((a+0xf3)&255)+(0x100 if a+0xf3>255 else 0);m2=0x4100+((a+0xf4)&255)+(0x100 if a+0xf4>255 else 0)
        x[m1]=seed^255;x[m2]=tag
        v=VM(w,x=x,d={0xa8:128},bits={0x23:1});assert v.run(0x551c,stop=0x55d1,stub=(0xc65e,))==('stop',0x55d1)
        assert bytes(v.x[0x35d0+i] for i in range(32))==rec and v.x[0x35df]==rec[15] and v.x[0x3fcf]==slot and v.x[0x7806]==slot
        assert v.get(0x48)==seed^255 and v.get(0x49)==tag and v.get(0xa8)==128;counts['ingress']+=1
    for b in range(1,256):
        v=VM(w,x={0x78e5:b},bits={0x23:1});assert v.run(0x551c)[0]=='ret' and not v.writes and (v.get(0x5c),v.get(0x5d))==(0xc7,0xb7);counts['ingress_guard']+=1
    # Exact status-length guard and fatal loop; do not invoke hardware.
    for hi,lo in itertools.product((0,1,255),(0,16,63,64,65,255)):
        if hi==0 and lo<=64:continue
        v=VM(w,x={0x4b1e:hi,0x4b1f:lo},d={0xa8:255});
        try:v.run(0x935f,limit=200)
        except ValueError as e:assert str(e)=='limit d6b7'
        else:raise AssertionError('unexpected return')
        assert v.x[0x3543]==v.x[0x3fd0]==0x12 and v.get(0xa8)==0x7e;counts['fault']+=1
    v=VM(w,x={0x50e5:1,0x50e2:1},bits={0:1});
    try:v.run(0xb974,limit=500)
    except ValueError as e:assert str(e) in ('limit b994','limit b997','limit b998','limit b99a','limit b99d','limit b99e','limit b9a0','limit b9a1')
    else:raise AssertionError('unexpected return')
    counts['nonprogress']+=1
    return {'baseline_sha256':BASE,'cases':counts,'total':sum(counts.values()),'scope':'offline original W2 status, cleanup, queue ingress prefix; C65E stub, explicit ready states, no physical USB'}
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(n,type=Path) for n in ('root','backup','output')];a=p.parse_args();r=run(a.root,a.backup);a.output.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(r)
