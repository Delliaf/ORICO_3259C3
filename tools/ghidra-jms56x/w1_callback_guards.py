#!/usr/bin/env python3
"""Bounded original W1 callback wrapper/guard replay; no IRQ scheduler."""
import argparse
from collections import Counter, defaultdict
import itertools
import json
from pathlib import Path
import zipfile
from w1_callback_interleave import ARCHIVE, BACKUP, RAW, CODE, KINDS, decode, need, sha

WRAPPERS = (((0xab27,0xab37,0xb2,0),(0xab39,0xab49,0xb2,1),(0xab4b,0xab5b,0xb2,2),
             (0xac1e,0xac2b,0xa2,0),(0xac2d,0xac3a,0xa2,1),(0xac3c,0xac49,0xa2,2),(0xac4b,0xac58,0xa2,3)),
            ((0x255b,0x2575,0xa2,0),(0x25e1,0x25f9,0xa2,1),(0x25fb,0x2613,0xa2,2),(0x2736,0x2740,0xb2,0)))
ERROR = {0x255b:0x2565,0x25e1:0x25e9,0x25fb:0x2603}


def execute(code, entry, stops, lo, target, bank, sp, ie, bit, sample):
    ram=bytearray(256);sfr=bytearray(256);sfr[lo]=target&255;sfr[lo+1]=target>>8
    sfr[0x81]=sp;sfr[0xa8]=ie;sfr[0xd0]=bank*8;sfr[0xe0]=0x5a;sfr[0x82]=0x34;sfr[0x83]=0x12
    ram[0x28]=bit<<7
    pc=entry;stack=[];reads=[];direct=[];steps=0;peak=sp
    def get(a):return ram[a] if a<128 else sfr[a]
    def put(a,v):
        if a<128:ram[a]=v&255
        else:sfr[a]=v&255
        direct.append(a)
    def dp():return sfr[0x82]|sfr[0x83]<<8
    while pc not in stops and steps<64:
        op=code[pc];steps+=1
        if op==0xe4:put(0xe0,0);pc+=1
        elif op==0xf5:put(code[pc+1],get(0xe0));pc+=2
        elif op==0x75:put(code[pc+1],code[pc+2]);pc+=3
        elif op==0x90:put(0x83,code[pc+1]);put(0x82,code[pc+2]);pc+=3
        elif op==0xe0:
            a=dp();need(a in sample,'unknown XDATA');reads.append(a);put(0xe0,sample[a]);pc+=1
        elif op in (0x60,0x70):
            rel=code[pc+1];rel=rel if rel<128 else rel-256
            pc+=2+(rel if bool(get(0xe0))==(op==0x70) else 0)
        elif op==0x85:put(code[pc+2],get(code[pc+1]));pc+=3
        elif op==0x12:
            ret=pc+3;stack.append(ret);ram[sfr[0x81]+1]=ret&255;ram[sfr[0x81]+2]=ret>>8
            sfr[0x81]+=2;peak=max(peak,sfr[0x81]);pc=code[pc+1]*256+code[pc+2]
        elif op==0x22:
            need(bool(stack),'unexpected RET');ret=ram[sfr[0x81]-1]|ram[sfr[0x81]]<<8
            need(ret==stack.pop(),'return frame');sfr[0x81]-=2;pc=ret
        elif op==0xa2:
            k=code[pc+1];need(k==0x47,'unexpected bit');sfr[0xd0]=(sfr[0xd0]&0x7f)|((ram[0x28]&0x80));pc+=2
        elif op==0x33:
            a=get(0xe0);carry=sfr[0xd0]>>7;put(0xe0,(a<<1)|carry);sfr[0xd0]=(sfr[0xd0]&0x7f)|(a&0x80);pc+=1
        elif op==0xe5:put(0xe0,get(code[pc+1]));pc+=2
        elif op==0x45:put(0xe0,get(0xe0)|get(code[pc+1]));pc+=2
        else:raise ValueError(f'unsupported opcode {op:02x} at {pc:04x}')
    need(pc in stops and not stack and sfr[0x81]==sp and sfr[0xa8]==ie and sfr[0xd0]&24==bank*8,'boundary/frame')
    need(not ({0xa8,lo,lo+1}&set(direct)),'IE or pointer write')
    return pc,dp(),sfr,reads,steps,peak-sp


def run(archive, backup):
    need(sha(archive.read_bytes())==ARCHIVE and sha(backup.read_bytes())==BACKUP,'archive identity')
    with zipfile.ZipFile(backup) as z:
        images=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))]
        need(len(images)==2 and len(images[0])==524288 and images[0]==images[1] and sha(images[0])==RAW and images[0].startswith(z.read('orico_header.bin')),'baseline')
    output=[]
    with zipfile.ZipFile(archive) as z:
        for b,(base,size) in enumerate(((0x1000,0xae00),(0x21000,0x2800))):
            decoded=decode(images[0][base:base+size]);code=decoded[:-4]
            need(decoded==z.read(f'local_only/decoded_bank{b}.bin') and sha(code)==CODE[b],'decoded identity')
            rows=[json.loads(line) for line in z.read(f'phase13/out/bank{b}_lossless_LOCAL.jsonl').splitlines()]
            starts={};pos=0
            for row in rows:
                data=bytes.fromhex(row['bytes']);need(row['offset']==pos and data==decoded[pos:pos+len(data)],'row identity')
                if row['kind'] in KINDS:starts[pos]=row
                pos+=len(data)
            need(pos==len(decoded),'coverage')
            targets=defaultdict(set);second=[]
            for p in starts:
                w=code[p:p+6]
                if len(w)==6 and w[0]==w[3]==0x75 and w[1] in (0xa3,0xb3) and w[4]==w[1]-1 and p+3 in starts:
                    targets[w[4]].add(w[2]*256+w[5]);second.append(p+3)
            inbound=Counter(r.get('target') for r in starts.values() if r.get('target') is not None)
            counts=Counter();details=[]
            for entry,jump,lo,index in WRAPPERS[b]:
                need(entry in starts and jump in starts and code[jump-7:jump+1]==bytes((0x85,lo,0x82,0x85,lo+1,0x83,0xe4,0x73)),'prefix')
                stops={jump,jump+1} if b==0 and lo==0xb2 else {jump,ERROR[entry]} if entry in ERROR else {jump}
                tally=Counter()
                for target,bank,sp,ie,bit,value in itertools.product(sorted(targets[lo]|{0}),range(4),(0x5f,0xaf),(0,0x80),(0,1),(0,1,255) if b==0 else (0,)):
                    sample={0xea5b:value,0xfda3:value}
                    pc,dp,sfr,reads,n,depth=execute(code,entry,stops,lo,target,bank,sp,ie,bit,sample)
                    if b==0 and lo==0xb2:
                        need(sfr[0x9b]==index and reads==[0xea5b] and depth==0,'B wrapper')
                        expect=jump+1 if value else jump
                    elif b==0:
                        need(sfr[0x96]==index and sfr[0x97]==value and reads==[0xfda3] and depth==2,'A wrapper')
                        expect=jump
                    elif lo==0xa2:
                        need(sfr[0x96]==index and sfr[0x97]==bit and not reads and depth==2,'A wrapper')
                        expect=jump if target else ERROR[entry]
                    else:
                        need(sfr[0x9b]==0 and not reads and depth==0,'B wrapper');expect=jump
                    need(pc==expect,'guard branch')
                    if pc==jump:need(dp==target and sfr[0xe0]==0,'computed target')
                    outcome='jump-boundary' if pc==jump else 'ret-boundary' if pc==jump+1 else 'zero-error-boundary'
                    tally[outcome]+=1;counts[outcome]+=1;counts['steps']+=n;counts['cases']+=1
                details.append({'entry':f'{entry:04X}','jump':f'{jump:04X}','direct_targets_to_entry':inbound[entry],
                                'direct_targets_to_reader_high':inbound[jump-4], 'outcomes':dict(sorted(tally.items()))})
            output.append({'bank':b,'counts':dict(sorted(counts.items())),'direct_targets_to_second_writer_sites':sum(bool(inbound[p]) for p in second),'wrappers':details})
    return {'banks':output,'scope':'supplied entry context; actual local opcode subset, no physical SFR/IRQ/ROM or computed-target execution proof'}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('backup',type=Path);a=p.parse_args()
    print(json.dumps(run(a.archive,a.backup),sort_keys=True))
