#!/usr/bin/env python3
"""Offline READ BUFFER local response/address/length audit. No device I/O."""
import argparse, hashlib, json, sys
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
VM_HASH='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'

def run(root,flash):
    raw=flash.read_bytes();assert hashlib.sha256(raw).hexdigest()==BASE
    w=raw[0x10000:0x1df65];assert w==raw[0x30000:0x3df65]
    path=root/'phase10/vm_w1.py';assert hashlib.sha256(path.read_bytes()).hexdigest()==VM_HASH
    sys.path.insert(0,str(path.parent));from vm_w1 import VM
    count=dict.fromkeys(('fixed_reply','bank_address','short_nonzero','chunk_counter','zero_offset'),0)
    for high in (0,1,255):
        for mid in (0,1,255):
            for low in range(256):
                v=VM(w,x={0x35e0:3,0x35e5:high,0x35e6:mid,0x35e7:low},d={0x86:0})
                assert v.run(0x1064)==('ret',0x10ad if high==mid==0 and low<4 else 0x12b5)
                expected=[(0x3a00,12),(0x3a01,2),(0x3a02,0),(0x3a03,0),(0x341c,0),(0x341d,4)]
                if high==mid==0 and low<4:expected += [(0x341c,0),(0x341d,low)]
                assert v.writes==expected and v.get(0x41)==4
                count['fixed_reply']+=1
    for bank in (0,1):
        for selector in (0,1,255):
            for a in range(256):
                v=VM(w,x={0x35e1:bank,0x4ff8:selector,0x35e2:a,0x35e3:0x23,0x35e4:0x45},d={0x86:0})
                assert v.run(0x1143)==('ret',0x1189)
                offset=2 if bool(bank)==bool(selector) else 0
                assert v.writes==[(0x3480,a),(0x347f,0x23),(0x347e,0x45)]+([(0x3480,(a+2)&255)] if offset else [])+[(0x342a,0),(0x342b,0),(0x342a,0x48),(0x342b,0xea),(0x3508,7)]
                assert v.get(0x46)==5 and v.bit(0x16)==1
                count['bank_address']+=1
    for length in range(4096):
        hi,lo=divmod(length,256)
        v=VM(w,x={0x35e2:1,0x35e3:0x23,0x35e4:0x45,0x35e5:0,0x35e6:hi,0x35e7:lo},d={0x86:0})
        assert v.run(0x118a)==('ret',0x120b)
        assert v.writes==[(0x341c,hi),(0x341d,lo),(0x3480,1),(0x347f,0x23),(0x347e,0x45),(0x3483,0),(0x3482,hi),(0x3481,lo),(0x342a,0),(0x342b,0),(0x342a,0x48),(0x342b,0xea),(0x3508,8)]
        assert v.get(0x46)==5 and v.bit(0x16)==1
        count['short_nonzero']+=1
    for rem in range(65536):
        hi,lo=divmod(rem,256)
        v=VM(w,x={0x35e6:0x12,0x35e7:0x34},d={0x86:0,0x37:hi,0x38:lo})
        assert v.run(0x1243)==('ret',0x1284 if rem else 0x12a7)
        if rem:
            n=min(rem,1024);r=rem-n
            assert v.writes==[(0x341c,n>>8),(0x341d,n&255),(0x342a,0),(0x342b,0),(0x342a,0x48),(0x342b,0xea),(0x3508,5)]
            assert (v.get(0x37),v.get(0x38))==divmod(r,256) and v.get(0x46)==1
        else:assert v.writes==[(0x341c,0x12),(0x341d,0x34)] and v.get(0x46)==4
        count['chunk_counter']+=1
    for length in (0,1,255,256,1023,1024,1025,2048,4095):
        hi,lo=divmod(length,256)
        v=VM(w,x={0x35e2:0,0x35e3:0,0x35e4:0,0x35e6:hi,0x35e7:lo},d={0x86:0})
        assert v.run(0x118a)==('ret',0x11c7)
        assert v.writes==[(0x341c,hi),(0x341d,lo)]+[(0x3a00+i,0) for i in range(1024)]+[(0x342a,0),(0x342b,0),(0x342a,0x48),(0x342b,0xea),(0x3508,6)]
        assert (v.get(0x37),v.get(0x38))==(hi,lo)
        count['zero_offset']+=1
    return {'baseline_sha256':BASE,'cases':count,'scope':'local 3C response/offset/counter fragments; no SPI, USB or hardware memory alias model'}

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('flash',type=Path);a=p.parse_args();print(json.dumps(run(a.root,a.flash),sort_keys=True,indent=2))
