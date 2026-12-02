#!/usr/bin/env python3
"""Offline alternate VPD83/B0 response branches; no device access."""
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
    s=s.replace(a,a+'\n            elif op==0x95:v=self.a-self.get(b())-self.c;self.a=v;self.c=int(v<0)\n            elif op==0xc5:a=b();v=self.get(a);self.put(a,self.a);self.a=v')
    ns={};exec(compile(s,'<local-vm>','exec'),ns);VM=ns['VM']
    counts=dict(limits_alt=0,identifier_alt=0,identifier_special=0)
    def machine(page,n,fields,port=0,context=0,mode=0):
        x={0x35e0:1,0x35e1:page,0x35e2:n>>8,0x35e3:n&255,0x35e4:0,0x3457:0x44,0x3458:0x45,**fields}
        return VM(w,x=x,d={0x40:port,0x43:context,0x44:0x44,0x47:mode,0xa8:128,0x99:0x5a})
    def check(v,want,n):
        assert v.run(0x82d0)[0]=='ret'
        assert bytes(v.x.get(0x3a00+i,0) for i in range(len(want)))==want,(want.hex(),bytes(v.x.get(0x3a00+i,0) for i in range(len(want))).hex())
        assert v.get(0x41)==4 and v.get(0xa8)==128 and v.get(0x99)==0x5a
        assert (v.x[0x341c]<<8|v.x[0x341d])==min(n,len(want))
    # All exponent byte values on per-context path; four logical port indices.
    for ctx,m in itertools.product(range(4),range(256)):
        port=(ctx+m)%4;n=(0,64,65535)[m%3];flag=m&1
        v=machine(0xb0,n,{0x3f10+ctx:m,0x3fa9+port:flag},port,ctx,14)
        out=bytearray(64);out[1]=0xb0;out[3]=60;out[7]=1<<max(0,3-m);mask=(65535>>m).to_bytes(4,'big')
        for p in (8,12,16):out[p:p+4]=mask
        if flag:out[22:24]=b'\xff\xc0';out[27]=out[31]=1
        check(v,bytes(out),n);counts['limits_alt']+=1
    # Synthetic identifier data with no space byte in the context field.
    # Test NAA prefix accepted/rejected, config/generated serial, four logical classes.
    for port,ctx,naa,configured,seed,n in itertools.product((0,1,0x44,0x45,255),range(4),(0x50,0x40),(0,1),range(2),(0,56,68)):
        t={0:0,1:0,0x44:5,0x45:13,255:127}[port]
        fields={0x34f7:1,0x3459:0,0x34ab:configured,0x705f:seed<<4}
        d=bytes(0x41+((seed+i)%26) for i in range(24));serial=bytes(0x61+((seed+i)%26) for i in range(20));fields.update({0x3e38+24*ctx+i:b for i,b in enumerate(d)});fields.update({0x34e0+i:b for i,b in enumerate(serial)})
        src=0x34b0+8*ctx if port<0x44 and ctx<2 else 0x34c0 if port==0x44 else 0x34c8 if port==0x45 else None
        rawid=bytes([naa|seed])+bytes(0x41+i for i in range(7))
        if src is not None:fields.update({src+i:b for i,b in enumerate(rawid)})
        desc=bytes([1,3,0,8])+rawid if src is not None and naa==0x50 else b''
        tail=serial if configured else w[0xbdca:0xbdd2]+bytes(f'{seed:X}','ascii')*12
        payload=desc+b'\x02\x01\0\x30'+d+tail+f'{ctx:04d}'.encode()
        v=machine(0x83,n,fields,port,ctx);check(v,bytes([t,0x83,0,len(payload)])+payload,n);counts['identifier_alt']+=1
    for ctx,configured,extra,seed,n in itertools.product(range(16),(0,1),(0,1),range(2),(56,68)):
        fields={0x34f7:extra,0x3459:1,0x34ab:configured,0x705f:seed<<4}
        data=bytes(0x41+i for i in range(8));fields.update({0x3e38+i:b for i,b in enumerate(data)})
        # Context 0/1 can prepend an eight-byte descriptor when its NAA nibble is 5.
        rawid=bytes([0x50|seed])+bytes(0x41+i for i in range(7))
        if ctx<2:fields.update({0x34b0+8*ctx+i:b for i,b in enumerate(rawid)})
        desc=b'\x01\x03\0\x08'+rawid if extra and ctx<2 else b''
        payload=desc+b'\x02\x01\0\x30'+data+b' '*16+w[0xbdca:0xbdd2]+bytes(f'{seed:X}','ascii')*12+b' '*4
        v=machine(0x83,n,fields,0,ctx);check(v,bytes([0,0x83,0,len(payload)])+payload,n);counts['identifier_special']+=1
    return {'baseline_sha256':BASE,'cases':counts,'total':sum(counts.values()),'scope':'offline alternate VPD branches with synthetic fields; no device access'}
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(n,type=Path) for n in ('root','backup','output')];a=p.parse_args();r=run(a.root,a.backup);a.output.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(r)
