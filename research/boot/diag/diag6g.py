#!/usr/bin/env python3
"""Offline original W2 VPD response contracts; no device access."""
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
    counts=dict(serial_config=0,serial_generated=0,identifier=0,limits=0,characteristics=0,provisioning=0,vendor_c1=0,rejected=0)
    def machine(page,n,fields,port=0,context=0,mode=0):
        x={0x35e0:1,0x35e1:page,0x35e2:n>>8,0x35e3:n&255,0x35e4:0,0x3457:0x44,0x3458:0x45,**fields}
        return VM(w,x=x,d={0x40:port,0x43:context,0x44:0x44,0x47:mode,0xa8:128,0x99:0x5a})
    def check(v,want,n):
        assert v.run(0x82d0)[0]=='ret'
        assert bytes(v.x.get(0x3a00+i,0) for i in range(len(want)))==want,(want.hex(),bytes(v.x.get(0x3a00+i,0) for i in range(len(want))).hex())
        assert v.get(0x41)==4 and v.get(0xa8)==128 and v.get(0x99)==0x5a
        assert (v.x[0x341c]<<8|v.x[0x341d])==min(n,len(want))
    for length,n,seed in itertools.product(range(1,21),(0,3,4,8,24,255,256,65535),range(8)):
        data=bytes((seed+17*i)&255 for i in range(20));v=machine(0x80,n,{0x3459:0,0x34ab:1,0x34f6:0,0x34f5:length,**{0x34e0+i:b for i,b in enumerate(data)}})
        check(v,bytes([0,0x80,0,length])+data[:length],n);counts['serial_config']+=1
    for a,b,c,k,n in itertools.product((0,1),(0,1),(0,1),range(256),(0,24,65535)):
        if a==0 and b==1 and c==0:continue
        v=machine(0x80,n,{0x3459:a,0x34ab:b,0x34f6:c,0x705f:k});check(v,b'\0\x80\0\x14'+w[0xbdca:0xbdd2]+bytes(f'{k>>4:X}','ascii')*12,n)
        assert v.reads.count(0x705f)==12;counts['serial_generated']+=1
    for page,port,ctx,n,seed in itertools.product((0x83,),(0,1),range(2),(0,4,56,255,65535),range(16)):
        data=bytes((seed+17*i)&255 for i in range(24));serial=bytes((seed+11*i)&255 for i in range(20));v=machine(page,n,{0x34f7:0,0x3459:0,0x34ab:1,**{0x3e38+24*ctx+i:b for i,b in enumerate(data)},**{0x34e0+i:b for i,b in enumerate(serial)}},port,ctx)
        want=b'\0\x83\0\x34\x02\x01\0\x30'+data+serial+f'{ctx:04d}'.encode();check(v,want,n);counts['identifier']+=1
    for a,b,flag,n in itertools.product(range(16),range(16),(0,1),(0,7,32,64,65535)):
        v=machine(0xb0,n,{0x3f10:a,0x3f11:b,0x3fa9:flag});out=bytearray(64);out[1]=0xb0;out[3]=60;m=max(a,b);out[7]=1<<max(0,3-m);mask=(65535>>m).to_bytes(4,'big')
        for p in (8,12,16):out[p:p+4]=mask
        if flag:out[22:24]=b'\xff\xc0';out[27]=out[31]=1
        check(v,bytes(out),n);counts['limits']+=1
    for p,mode,flag,n,k in itertools.product(range(4),(0,14),(0,1),(0,8,64,65535),range(16)):
        a=(k*4097)&65535;b=a if flag else a^1;v=machine(0xb1,n,{0x3fa9+p:flag,0x4c00:a>>8,0x4c01:a&255,0x4c02:b>>8,0x4c03:b&255,0x4c00+2*p:a>>8,0x4c01+2*p:a&255},p,mode=mode)
        out=bytearray(64);out[1]=0xb1;out[3]=60;out[7]=2
        if mode==14:out[4:6]=(1 if flag else a).to_bytes(2,'big')
        else:
            x=v.x;u=x[0x4c00]*256+x[0x4c01];z=x[0x4c02]*256+x[0x4c03];out[4:6]=(u if u==z else 0).to_bytes(2,'big')
        check(v,bytes(out),n);counts['characteristics']+=1
    for p,k,n in itertools.product(range(4),range(256),(0,4,8,255,65535)):
        v=machine(0xb2,n,{0x3fa9+p:k},p);check(v,bytes([0,0xb2,0,4,1,128 if k else 0,0,0]),n);counts['provisioning']+=1
    for p,n in itertools.product((0,0x44,0x45,255),(0,4,12,255,65535)):
        v=machine(0xc1,n,{},p);t={0:0,0x44:5,0x45:13,255:127}[p];check(v,bytes([t,0xc1,0,8,128])+w[0x5cc4:0x5ccb],n);counts['vendor_c1']+=1
    for page,p in itertools.product((0xb0,0xb1,0xb2),(0x44,0x45,255)):
        v=machine(page,255,{},p);assert v.run(0x82d0,stop=0x2146)==('stop',0x2146);counts['rejected']+=1
    return {'baseline_sha256':BASE,'cases':counts,'total':sum(counts.values()),'scope':'original W2 response bodies, synthetic inputs; no live IO; VPD83 restricted branch, B0 bounded inputs'}
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(n,type=Path) for n in ('root','backup','output')];a=p.parse_args();r=run(a.root,a.backup);a.output.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(r)
