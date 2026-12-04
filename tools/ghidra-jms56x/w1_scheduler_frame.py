#!/usr/bin/env python3
"""Original W1 linked-dispatch frame replay with byte-addressed stack.
No peripheral access, real IRQ execution, or inferred physical mapping.
"""
import argparse
from collections import Counter
import itertools
import json
from pathlib import Path
import zipfile
from w1_callback_interleave import ARCHIVE, BACKUP, RAW, CODE, KINDS, decode, need, sha

SITES = ((0x93c0,0x93eb,0x2c),(0x1e0c,0x1e37,0x3b))
PAIRS = ((0x4100,0x4200),(0xfffe,0x4200),(0x4100,0xffff),(0x4100,0x4100),(0x4100,0x4102),(0x4100,0x4103))


def replay(code, entry, stop, pair, rb, sp, ie, old, mem):
    ram=bytearray((i*17+0x53)&255 for i in range(256));sfr=bytearray(128)
    ram[pair]=old>>8;ram[pair+1]=old&255
    sfr[1]=sp;sfr[0x28]=ie;sfr[0x50]=rb*8
    pc=entry;reads=[];pushed=[];ie_changes=[];steps=0
    def get(a):return ram[a] if a<128 else sfr[a-128]
    def put(a,v):
        if a<128:ram[a]=v&255
        else:sfr[a-128]=v&255
        if a==0xa8:ie_changes.append((pc,v&255))
    def dp():return get(0x82)|get(0x83)<<8
    def setdp(v):put(0x82,v&255);put(0x83,(v>>8)&255)
    def result(status):
        top=get(0x81);frame=ram[(top-1)&255]|ram[top]<<8
        return status,pc,dp(),ram[pair]*256+ram[pair+1],top,frame,get(0xa8),get(0xe0),reads,pushed,ie_changes,steps
    while pc!=stop and steps<64:
        op=code[pc];steps+=1
        if op==0x75:put(code[pc+1],code[pc+2]);pc+=3
        elif op==0x90:setdp(code[pc+1]*256+code[pc+2]);pc+=3
        elif op==0xc0:
            a=code[pc+1];v=get(a);put(0x81,get(0x81)+1);top=get(0x81);ram[top]=v;pushed.append((top,v));pc+=2
        elif op in (0xc2,0xd2):
            need(code[pc+1]==0xaf,'unknown bit');put(0xa8,(get(0xa8)&127)|(128 if op==0xd2 else 0));pc+=2
        elif op==0x85:put(code[pc+2],get(code[pc+1]));pc+=3
        elif op==0xa3:setdp((dp()+1)&65535);pc+=1
        elif op==0xe0:
            a=dp()
            if a not in mem:return result('unseeded-read')
            reads.append((a,mem[a],get(0xa8)));put(0xe0,mem[a]);pc+=1
        elif op==0xfe:ram[rb*8+6]=get(0xe0);pc+=1
        elif op==0xf5:put(code[pc+1],get(0xe0));pc+=2
        elif op==0x8e:put(code[pc+1],ram[rb*8+6]);pc+=2
        elif op==0xe4:put(0xe0,0);pc+=1
        else:raise ValueError(f'unsupported {op:02x} at {pc:04x}')
    need(pc==stop and code[pc]==0x73,'jump boundary')
    return result('jump')


def matrix(code, entry, stop, pair):
    counts=Counter();digest=__import__('hashlib').sha256()
    for rb,sp,ie,(old,nxt),target in itertools.product(range(4),range(256),(0,0x80,0xff),PAIRS,(0,0x1234,0xffff)):
        # A single map models aliasing of node fields. Node link is written first;
        # target fields are then seeded and may overwrite the link.
        mem={(old+2)&65535:nxt>>8,(old+3)&65535:nxt&255}
        mem[nxt]=target>>8;mem[(nxt+1)&65535]=target&255
        link=mem[(old+2)&65535]*256+mem[(old+3)&65535]
        stack={(sp+1)&255,(sp+2)&255};hazard=bool(stack&{pair,pair+1,rb*8+6})
        alias=bool({(old+2)&65535,(old+3)&65535}&{nxt,(nxt+1)&65535})
        row=replay(code,entry,stop,pair,rb,sp,ie,old,mem)
        status,pc,dp,node,top,frame,final_ie,acc,reads,push,changes,steps=row
        need(push==[((sp+1)&255,(entry+3)&255),((sp+2)&255,(entry+3)>>8)],'push order')
        need(changes[:2]==[(entry,5),(entry+10,5)],'initial IE sequence')
        need(all(v==5 for _,_,v in reads[:2]) and all(v==0x85 for _,_,v in reads[2:]),'read IE')
        counts['cases']+=1;counts['attempted_steps']+=steps;counts['stack_overlap_cases']+=hazard;counts['node_alias_cases']+=alias
        if not hazard:
            want=[(old+2)&65535,(old+3)&65535,link,(link+1)&65535]
            need(node==link and frame==entry+3 and top==(sp+2)&255,'nonoverlap frame/node')
            if all(a in mem for a in want):
                need(status=='jump' and dp==mem[link]*256+mem[(link+1)&65535] and acc==0 and final_ie==0x85 and [a for a,_,_ in reads]==want,'nonoverlap dispatch')
            else:need(status=='unseeded-read','nonoverlap unknown link')
        if status=='jump':
            counts['jump_boundary']+=1
            counts['frame_changed']+=frame!=entry+3
            counts['frame_changed_with_stack_overlap']+=hazard and frame!=entry+3
            need(final_ie==0x85 and acc==0,'jump final state')
        else:counts['unseeded_read']+=1
        digest.update(repr((rb,sp,ie,old,nxt,target,row)).encode())
    return dict(sorted(counts.items())),digest.hexdigest()


def audit(archive, backup):
    need(sha(archive.read_bytes())==ARCHIVE and sha(backup.read_bytes())==BACKUP,'archive identity')
    with zipfile.ZipFile(backup) as z:
        images=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))];raw=images[0];need(len(images)==2 and len(raw)==524288 and sha(raw)==RAW and raw==images[1] and raw.startswith(z.read('orico_header.bin')),'baseline')
    out=[]
    with zipfile.ZipFile(archive) as z:
        for b,(base,size) in enumerate(((0x1000,0xae00),(0x21000,0x2800))):
            decoded=decode(raw[base:base+size]);code=decoded[:-4]
            need(decoded==z.read(f'local_only/decoded_bank{b}.bin') and sha(code)==CODE[b],'decoded identity')
            starts={};pos=0
            for row in map(json.loads,z.read(f'phase13/out/bank{b}_lossless_LOCAL.jsonl').splitlines()):
                data=bytes.fromhex(row['bytes']);need(row['offset']==pos and data==decoded[pos:pos+len(data)],'classification')
                if row['kind'] in KINDS:starts[pos]=data
                pos+=len(data)
            need(pos==len(decoded),'coverage')
            entry,stop,pair=SITES[b];p=entry
            while p<=stop:need(p in starts,'prefix boundary');p+=len(starts[p])
            need(p==stop+1,'prefix end')
            counts,h=matrix(code,entry,stop,pair)
            out.append({'bank':b,'counts':counts,'trace_sha256':h})
    return {'banks':out,'scope':'actual local linked-dispatch opcodes, explicit byte stack and synthetic XDATA; no IRQ, target body, physical stack or node provenance proof'}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('backup',type=Path);a=p.parse_args()
    print(json.dumps(audit(a.archive,a.backup),sort_keys=True))
