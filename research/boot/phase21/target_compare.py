#!/usr/bin/env python3
"""Owner-local target W1 and UAS descriptor evidence; never writes firmware."""
import argparse,hashlib,itertools,json,re,zipfile
from pathlib import Path
from audit import dec
from window1_codec import transform,verify_inner
from vm_w1 import VM
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
def sha(b):return hashlib.sha256(b).hexdigest()
def descriptors(c):
    out=[]
    for m in re.finditer(rb'\x09\x04\x00\x01\x04\x08\x06\x62',c):
        p=m.start();q=p+9;eps=[]
        for i in range(4):
            assert c[q:q+2]==b'\x07\x05' and c[q+3]&3==2
            ep=c[q+2];size=int.from_bytes(c[q+4:q+6],'little');q+=7;ss=False
            if c[q:q+2]==b'\x06\x30':ss=True;q+=6
            assert c[q:q+2]==b'\x04\x24';pipe=c[q+2];q+=4
            eps.append([ep,size,pipe,ss])
        assert [x[2] for x in eps]==[1,2,3,4]
        out.append({'cpu':f'{p:04X}','span':q-p,'ep':eps,'normalized_sha256':sha(c[p:p+8]+b'\0'+c[p+9:q])})
    return out

def main():
    ap=argparse.ArgumentParser();ap.add_argument('baseline',type=Path);ap.add_argument('out',type=Path);v=ap.parse_args()
    with zipfile.ZipFile(v.baseline) as z:
        names=[n for n in z.namelist() if n.endswith(('spi_1.bin','spi_2.bin'))];assert len(names)==2
        a,b=[z.read(n) for n in names];assert a==b and sha(a)==BASE
    w=[]
    for bank in (0,0x20000):
        c=a[bank+0x1000:bank+0xfffc];c=transform(c[:(len(c.rstrip(b'\0'))+3)&~3]);assert verify_inner(c);w.append(c)
    count=0
    for p,s,e in itertools.product(range(256),range(256),(0,0x55,0xff)):
        vm=VM(w[0],d={0x94:p,0x96:s,0xe6:e});assert vm.run(0x3b4c,stop=0x3bfb)==('stop',0x3bfb)
        assert vm.writes==[(0xfdfe,1),(0xfdf8,1),(0xfd1a,p),(0xfd1b,1),(0xf6f0,s),(0xf6f1,e),(0xf6f5,2),(0xf6f6,0),(0xf6f7,s)]
        count+=1
    count2=0
    for x,y in itertools.product(range(256),repeat=2):
        vm=VM(w[1],x={0xf011:x,0xf111:y});assert vm.run(0x2450)==('ret',0x2474)
        expected=([(0xfa00,8),(0xfa01,24)] if x==0 else [(0xfa00,24)])+([(0xfa0a,8),(0xfa0b,24)] if y==0 else [(0xfa0a,24)])
        assert vm.writes==expected;count2+=1
    # Verify both W2 copies in previously established logical range.
    c=a[0x10000:0x1df65];assert c==a[0x30000:0x3df65]
    result={'baseline_sha256':BASE,'target_w1_b0_context_write_cases':count,'target_w1_b1_f011_f111_gpio_cases':count2,'target_w2_uas':descriptors(c),'scope':'bounded original instructions, fixed synthetic SFR/XDATA, no physical mapping; descriptors normalized only iInterface'}
    v.out.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
