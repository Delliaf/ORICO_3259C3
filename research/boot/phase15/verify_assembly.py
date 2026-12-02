#!/usr/bin/env python3
"""Read-only full-image no-op assembly/CRC regression. Rejects any changed bytes.
This is not a linker, update tool, or firmware generator. No binary output.
"""
import argparse,hashlib,json,sys
from pathlib import Path

def crc_words(data,init):
    if len(data)%4:raise ValueError('unaligned CRC range')
    s=init
    for i in range(0,len(data),4):
        s ^= int.from_bytes(bytes(int(f"{v:08b}"[::-1],2) for v in data[i:i+4]),'little')
        for _ in range(32):s=((s<<1)&0xffffffff)^(0x04c11db7 if s&0x80000000 else 0)
    return s

def main(root,baseline,out):
    sys.path[:0]=[str(root/'phase13'),str(root/'research/tools')]
    from assemble_w1 import Assembler
    from window1_codec import load_image,BASELINE,BANKS,transform,verify_inner,with_inner_checksum
    base=load_image(baseline)
    asm=Assembler(root/'phase2/audit.py')
    blocks=[asm.assemble((root/f'phase13/out/bank{i}_W1_LOCAL.asm').read_text().splitlines()) for i in range(2)]
    w2=asm.assemble((out/'w2_LOCAL.asm').read_text().splitlines())
    def rebuild(original,b,w):
        if len(original)!=524288 or hashlib.sha256(original).hexdigest()!=BASELINE:raise ValueError('baseline mismatch')
        if len(b)!=2 or len(w)!=0xdf65:raise ValueError('extent mismatch')
        image=bytearray(original);checks=[]
        for i,(off,length) in enumerate(BANKS):
            if len(b[i])!=length or not verify_inner(b[i]):raise ValueError('W1 extent/inner CRC mismatch')
            encoded=transform(with_inner_checksum(b[i]))
            if encoded!=original[off:off+length]:raise ValueError('W1 changed; rejected')
            image[off:off+length]=encoded
        for bank in (0,0x20000):
            off=bank+0x10000
            if original[off:off+len(w)]!=w:raise ValueError('W2 changed; rejected')
            image[off:off+len(w)]=w
            for start,stop,name in [(0,0x3fc,'header'),(0x400,0x7fc,'config'),(0x1000,0xfffc,'window1'),(0x10000,0x1fff8,'window2'),(0x400,0x1fffc,'footer')]:
                value=crc_words(image[bank+start:bank+stop],0 if name=='footer' else 0xffffffff)
                if name=='footer':value^=0x9f364376
                stored=int.from_bytes(original[bank+stop:bank+stop+4],'big')
                if value!=stored:raise ValueError('outer CRC mismatch')
                image[bank+stop:bank+stop+4]=value.to_bytes(4,'big')
                checks.append({'bank':bank//0x20000,'field':name,'crc':f'{value:08X}'})
        if image!=original:raise ValueError('full image mismatch')
        return checks
    checks=rebuild(base,blocks,w2)
    def flip(data):return bytes([data[0]^1])+data[1:]
    negative=0
    for args in [(flip(base),blocks,w2),(base,[flip(blocks[0]),blocks[1]],w2),(base,[with_inner_checksum(flip(blocks[0])),blocks[1]],w2),(base,blocks,flip(w2)),(base,blocks,w2[:-1])]:
        try:rebuild(*args)
        except ValueError:negative+=1
        else:raise RuntimeError('accepted changed input')
    report={'baseline':BASELINE,'image_bytes':len(base),'inner_checks':2,'outer_checks':checks,'full_image_equal':True,'negative_tests':negative,'output_image_written':False,'scope':'original-only text assembly and no-op packing; not C/ASM firmware link'}
    (out/'assembly_verify.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,indent=2))
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('baseline',type=Path);p.add_argument('out',type=Path);a=p.parse_args();main(a.root.resolve(),a.baseline,a.out)
