#!/usr/bin/env python3
"""Offline W2 fixed CODE/status responses and state provenance; no transport."""
import argparse, hashlib, json, sys
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
VM_HASH='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'

def run(root, flash):
    raw=flash.read_bytes();assert hashlib.sha256(raw).hexdigest()==BASE
    w=raw[0x10000:0x1df65];assert w==raw[0x30000:0x3df65]
    path=root/'phase10/vm_w1.py';assert hashlib.sha256(path.read_bytes()).hexdigest()==VM_HASH
    sys.path.insert(0,str(path.parent));from vm_w1 import VM
    count=dict.fromkeys(('fixed_code','status','config_projection','status_producer','status_clear','dispatch','gate','paired_stage'),0)
    for bank in range(4):
        for ea in (0,1):
            for n in range(256):
                flag=(n^0xa5)&255
                x={0x35e2:n,0x3463:flag};x.update({0x3a00+i:0xcc for i in range(257)})
                v=VM(w,x=x,d={0x86:0,0xa8:ea<<7,0xd0:bank<<3})
                assert v.run(0x28d1)==('ret',0x2906)
                expected=[(0x3a00+i,0) for i in range(n or 256)]+[(0x3a00+i,b) for i,b in enumerate(w[0xbdb2:0xbdb9])]+[(0x3a12,flag),(0x3a13,1),(0x341c,0),(0x341d,n)]
                assert v.writes==expected and v.get(0x41)==4 and v.get(0xa8)==ea<<7 and v.get(0x86)==0
                assert v.reads==[0x35e2,0x3463,0x35e2]
                count['fixed_code']+=1
            for value in range(256):
                v=VM(w,x={0x3465:value,0x3a01:0xcc},d={0x86:0,0xa8:ea<<7,0xd0:bank<<3})
                assert v.run(0x290d)==('ret',0x2920)
                assert v.writes==[(0x3a00,value),(0x341c,0),(0x341d,1)] and v.x[0x3a01]==0xcc and v.get(0x41)==4
                assert v.reads==[0x3465] and v.get(0xa8)==ea<<7
                count['status']+=1
                v=VM(w,x={0x3465:value},d={0x86:0,0xa8:ea<<7,0xd0:bank<<3})
                assert v.run(0x2907)==('ret',0x290c) and v.writes==[(0x3465,0)]
                count['status_clear']+=1
                for select in (0,1):
                    v=VM(w,x={0x4ff8:select,0x4ff9:value},d={0x86:0,0xa8:ea<<7,0xd0:bank<<3})
                    assert v.run(0x863c,stop=0x8651)==('stop',0x8651)
                    q=((value&15)<<4)|select
                    assert v.writes==[(0x3463,q),(0x7cd8,q)] and v.reads==[0x4ff9,0x4ff8]
                    count['config_projection']+=1
            for mode in (0,1):
                v=VM(w,d={0x86:0,0xa8:ea<<7,0xd0:bank<<3},bits={2:mode})
                assert v.run(0xc9d4)==('ret',0xc9f6 if mode else 0xc9ef)
                assert v.writes==[(0x35f8+i,0) for i in range(4)]+[(0x3465,2),(0x35fc,2)]
                assert v.get(0x41)==1 and v.bit(3)==1
                assert (v.get(0x58),v.get(0x59))==((0xdb,0x20) if mode else (0xc1,0x4b))
                count['status_producer']+=1
    # Stop before every selected sub-operation (including unknown/mutating paths).
    stage1={0x15:0x274a,0x20:0x278e,0x23:0x27b5,0xa3:0x27db,0x12:0x2726}
    stage2={0x26:0x2887,0x31:0x289e,0x32:0x28af,0x33:0x28c0,0xa0:0x28d1,0xa1:0x2907,0xa2:0x290d,0x0f:0x284e}
    for state in range(256):
        for selector in range(256):
            v=VM(w,x={0x3508:state,0x35e0:4,0x35e1:selector},d={0x86:0,0x41:0x55,0x46:0x66})
            if state==0:
                scheduled=selector in stage1
                assert v.run(0x26a3)==('ret',0x26f0 if scheduled else 0x2701)
                assert v.x[0x3508]==(1 if scheduled else 2) and v.bit(0x16)==1
                assert (v.x[0x342a],v.x[0x342b])==(0x48,0xea)
                assert v.get(0x46)==(3 if scheduled else 0x66)
                assert v.get(0x41)==(4 if selector in (0x15,0x23,0x12) else 0x55)
            else:
                target=stage1.get(selector,0x2811) if state==1 else stage2.get(selector,0x2929) if state==2 else 0x2921
                assert v.run(0x26a3,stop=target)==('stop',target)
                assert v.writes==[(0x3508,(state+1)&255)]
            count['dispatch']+=1
    for gate in range(256):
        if gate==4:continue
        v=VM(w,x={0x3508:0,0x35e0:gate},d={0x86:0,0x40:0})
        assert v.run(0x26a3)==('ret',0x292e)
        assert v.writes==[(0x3508,1),(0x3488,2)] and v.get(0x41)==3 and v.get(0x42)==1
        count['gate']+=1
    # Same VM, explicit successive calls, no simulated transport completion.
    for selector in (0xa0,0xa2):
        for n in range(256):
            v=VM(w,x={0x3508:0,0x35e0:4,0x35e1:selector,0x35e2:n,0x3463:0x54,0x3465:2},d={0x86:0})
            assert v.run(0x26a3)==('ret',0x2701)
            assert v.x[0x3508]==2 and v.bit(0x16)==1
            assert v.run(0x26a3)==('ret',0x2906 if selector==0xa0 else 0x2920)
            assert v.x[0x3508]==3 and v.get(0x41)==4
            assert (v.x[0x341c],v.x[0x341d])==(0,n if selector==0xa0 else 1)
            count['paired_stage']+=1
    return {'baseline_sha256':BASE,'vm_sha256':VM_HASH,'cases':count,'fixed_code_source':'BDB2-BDB8','fixed_code_sha256':hashlib.sha256(w[0xbdb2:0xbdb9]).hexdigest(),'scope':'local original W2 fragments only; no USB, physical SPI, ROM or IRQ model'}

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('flash',type=Path);a=p.parse_args();print(json.dumps(run(a.root,a.flash),sort_keys=True,indent=2))
