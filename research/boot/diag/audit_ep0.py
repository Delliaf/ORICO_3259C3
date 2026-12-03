#!/usr/bin/env python3
"""Bounded original W2 EP0 classifier. Stops before downstream handlers."""
import argparse,collections,hashlib,json
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'

def route(w,t,r,value,index,length,enabled):
    x={0x35c0:t,0x35c1:r,0x35c2:value>>8,0x35c3:value&255,0x35c4:index>>8,0x35c5:index&255,0x341a:length>>8,0x341b:length&255,0x35b4:0x80,0x35b5:enabled}
    d={};a=dp=c=r7=0;p=0x2bae
    for _ in range(160):
        if not 0x2bae<=p<=0x2dba:return f'tail:{p:04X}'
        op=w[p];p+=1
        if op==0x90:dp=(w[p]<<8)|w[p+1];p+=2
        elif op==0xe0:a=x.get(dp,0)
        elif op==0xf0:x[dp]=a
        elif op==0xa3:dp=(dp+1)&65535
        elif op==0x64:a^=w[p];p+=1
        elif op==0x54:a&=w[p];p+=1
        elif op==0xff:r7=a
        elif op==0xc3:c=0
        elif op==0x94:
            a-=w[p]+c;p+=1;c=int(a<0);a&=255
        elif op==0x74:a=w[p];p+=1
        elif op==0x75:d[w[p]]=w[p+1];p+=2
        elif op==0x02:p=(w[p]<<8)|w[p+1]
        elif op in (0x60,0x70,0x50):
            v=w[p];p+=1
            if (op==0x60 and a==0) or (op==0x70 and a!=0) or (op==0x50 and not c):p+=v if v<128 else v-256
        elif op in (0xb4,0xbf):
            z,v=w[p:p+2];p+=2;left=a if op==0xb4 else r7;c=int(left<z)
            if left!=z:p+=v if v<128 else v-256
        elif op==0x22:
            if x[0x35b4]==255:return 'reject'
            if d:return f'pointer:{d[0x39]:02X}:{d[0x3a]:02X}{d[0x3b]:02X}'
            if x[0x35b4]==0x82:return 'set_address_local'
            return 'return_local'
        else:raise AssertionError((hex(p-1),hex(op)))
    raise AssertionError('step limit')

def expected(t,r,v,i,n,en):
    if t==0x80 and r==6:return 'tail:0046'
    if t&0xe0==0x80 and r==0 and v==0 and n==2:return 'tail:630A'
    if (t,r,v,i,n)==(0x80,8,0,0,1):return 'pointer:01:3413'
    if (t,r,v,i,n)==(0x81,10,0,0,1):return 'pointer:01:3410'
    if (t,r,v,i,n)==(0xa1,0xfe,0,0,1):return 'pointer:01:3487'
    if (t,r,v,i,n)==(0x21,0xff,0,0,0):return 'tail:DE2E'
    if t==0 and r==5 and v<128 and i==0 and n==0:return 'set_address_local'
    if t==0 and r==9 and i==0 and n==0:return 'tail:A48F'
    if t==1 and r==11 and i==0 and n==0:return 'tail:BB89'
    if t&0xe0==0 and r==3 and n==0 and en:return 'tail:5F89'
    if t&0xe0==0 and r==1 and n==0:return 'tail:606E'
    if (t,r,v,i,n)==(0,0x30,0,0,6):return 'return_local'
    if t==0 and r==0x31 and i==0 and n==0:return 'return_local'
    return 'reject'

def run(flash):
    raw=flash.read_bytes();assert hashlib.sha256(raw).hexdigest()==BASE
    w=raw[0x10000:0x1df65];assert w==raw[0x30000:0x3df65]
    counts=collections.Counter();accepted=[]
    for t in range(256):
        for r in range(256):
            for n in (0,1,2,6):
                got=route(w,t,r,0,0,n,1);assert got==expected(t,r,0,0,n,1),(t,r,n,got);counts[got]+=1
                if got!='reject':accepted.append((t,r,n))
    additional=collections.Counter()
    # Selected guards, not a Cartesian enumeration of all 16-bit setup values.
    for t,r,n in accepted:
        for v in (0,1,127,128,255,256,65535):
            for i in (0,1,256,65535):
                for en in (0,1):
                    got=route(w,t,r,v,i,n,en);assert got==expected(t,r,v,i,n,en),(t,r,v,i,n,en,got);additional[got]+=1
    return {'baseline_sha256':BASE,'scope':'2BAE..2DBA with prepared setup fields, stop before tail target; no physical USB','primary_cases':sum(counts.values()),'primary_outcomes':dict(counts),'guard_cases':sum(additional.values()),'guard_outcomes':dict(additional),'vendor_type_accepted_primary':sum(1 for t,r,n in accepted if t&0x60==0x40)}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('flash',type=Path);a=p.parse_args();print(json.dumps(run(a.flash),sort_keys=True,indent=2))
