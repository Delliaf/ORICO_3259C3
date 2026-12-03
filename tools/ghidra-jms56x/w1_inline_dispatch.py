#!/usr/bin/env python3
"""Original W1 inline dispatch/copy, bounded byte stack and explicit CODE reads."""
import argparse
from collections import Counter, defaultdict
import csv
import itertools
import json
from pathlib import Path
import zipfile
from w1_callback_interleave import ARCHIVE, BACKUP, RAW, CODE, KINDS, decode, need, sha


def run(code, call, stop, bank, sp, ie, key, dest, lo, hi):
    ram=bytearray((i*17+key)&255 for i in range(256));sfr=bytearray(128)
    sfr[1]=sp;sfr[0x28]=ie;sfr[0x50]=bank*8;sfr[0x60]=key
    sfr[2]=dest&255;sfr[3]=dest>>8;sfr[0x70]=0x53
    pc=call;reads=[];writes=[];returns=[];peak=sp;steps=0
    def get(a):return ram[a] if a<128 else sfr[a-128]
    def put(a,v):
        if a<128:ram[a]=v&255
        else:sfr[a-128]=v&255
    def dp():return get(0x82)|get(0x83)<<8
    def setdp(v):put(0x82,v&255);put(0x83,(v>>8)&255)
    def push(v):
        nonlocal peak
        n=get(0x81)+1;need(n<256,'stack wrap');put(0x81,n);ram[n]=v&255;peak=max(peak,n)
    def pop():
        n=get(0x81);need(n>sp,'stack underflow');v=ram[n];put(0x81,n-1);return v
    def exchange(a):v=get(a);put(a,get(0xe0));put(0xe0,v)
    while steps<2048:
        op=code[pc];steps+=1
        if op==0x12:
            ret=pc+3;push(ret&255);push(ret>>8);returns.append(ret);pc=int.from_bytes(code[pc+1:pc+3],'big')
        elif op==0xd0:put(code[pc+1],pop());pc+=2
        elif op==0x22:
            upper=pop();lower=pop();pc=(upper<<8)|lower
            need(len(returns)>1 and pc==returns.pop(),'nested RET frame')
        elif op==0xe4:put(0xe0,0);pc+=1
        elif op==0x74:put(0xe0,code[pc+1]);pc+=2
        elif op==0xa3:setdp((dp()+1)&65535);pc+=1
        elif op==0x93:
            addr=(dp()+get(0xe0))&65535;need(lo<=addr<hi,'CODE outside inline table');reads.append(addr);put(0xe0,code[addr]);pc+=1
        elif op in (0x60,0x70,0x80):
            v=code[pc+1];v=v if v<128 else v-256
            take=op==0x80 or (op==0x60 and get(0xe0)==0) or (op==0x70 and get(0xe0)!=0)
            pc+=2+(v if take else 0)
        elif op==0xf8:ram[bank*8]=get(0xe0);pc+=1
        elif op==0xa8:ram[bank*8]=get(code[pc+1]);pc+=2
        elif op==0x88:put(code[pc+1],ram[bank*8]);pc+=2
        elif op==0x85:put(code[pc+2],get(code[pc+1]));pc+=3
        elif op==0xf5:put(code[pc+1],get(0xe0));pc+=2
        elif op==0x68:put(0xe0,get(0xe0)^ram[bank*8]);pc+=1
        elif op==0xc5:exchange(code[pc+1]);pc+=2
        elif op==0xc8:exchange(bank*8);pc+=1
        elif op==0xf0:writes.append((dp(),get(0xe0)));pc+=1
        elif op==0x73:
            need(pc==stop and get(0xe0)==0 and get(0x81)==sp and returns==[call+3],'special exit/frame')
            need(get(0xa8)==ie and get(0xd0)&24==bank*8,'IE/bank')
            return dp(),reads,writes,steps,peak-sp
        else:raise ValueError(f'unsupported {op:02x} at {pc:04x}')
    raise ValueError('budget')


def audit(archive, backup):
    need(sha(archive.read_bytes())==ARCHIVE and sha(backup.read_bytes())==BACKUP,'archive identity')
    with zipfile.ZipFile(backup) as z:
        images=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))];raw=images[0];need(len(images)==2 and len(raw)==524288 and sha(raw)==RAW and raw==images[1] and raw.startswith(z.read('orico_header.bin')),'baseline')
    with zipfile.ZipFile(archive) as z:
        decoded=decode(raw[0x1000:0xbe00]);need(decoded==z.read('local_only/decoded_bank0.bin') and sha(decoded[:-4])==CODE[0],'decoded identity');code=decoded[:-4]
        rows={};inline=[];p=0
        for row in map(json.loads,z.read('phase13/out/bank0_lossless_LOCAL.jsonl').splitlines()):
            data=bytes.fromhex(row['bytes']);need(row['offset']==p and decoded[p:p+len(data)]==data,'classification')
            if row['kind'] in KINDS:rows[p]=row
            if row['kind'].startswith('inline-'):inline.append((p,data,row['kind']))
            p+=len(data)
        need(p==len(code)+4,'coverage')
        catalog=defaultdict(dict)
        for r in csv.DictReader(z.read('phase12/out/switch_cases.csv').decode().splitlines()):
            k=r['key'];catalog[int(r['call'],16)][k if k=='default' else int(k,16)]=int(r['target'],16)
        counts=Counter();switch_sizes=[];digest=__import__('hashlib').sha256()
        for lo,data,kind in inline:
            call=lo-3;hi=lo+len(data);need(call in rows and code[call]==0x12,'inline call')
            if kind=='inline-switch-data':
                need(code[call+1:lo]==b'\x7c\xe6','switch helper')
                keys={};p=0
                while p+4<=len(data):
                    t=int.from_bytes(data[p:p+2],'big')
                    if t==0:keys['default']=int.from_bytes(data[p+2:p+4],'big');p+=4;break
                    need(data[p+2] not in keys,'duplicate key');keys[data[p+2]]=t;p+=3
                need(p==len(data) and keys==catalog[call] and all(t in rows for t in keys.values()),'table oracle')
                switch_sizes.append(len(keys)-1)
                for key,bank,sp,ie in itertools.product(range(256),range(4),(0x5f,0xaf),(0,0x80)):
                    r=run(code,call,0x7d00,bank,sp,ie,key,0x1234,lo,hi)
                    target,reads,writes,steps,depth=r
                    need(target==keys.get(key,keys['default']) and not writes and depth==2,'selector result')
                    counts['switch_cases']+=1;counts['switch_code_reads']+=len(reads);counts['switch_steps']+=steps;counts['switch_default']+=key not in keys
                    digest.update(repr((call,key,bank,sp,ie,r)).encode())
            else:
                need(kind=='inline-constant-data' and len(data)==4 and code[call+1:lo]==b'\x7c\xb5' and hi in rows,'copy helper')
                for bank,sp,ie,dest in itertools.product(range(4),(0x5f,0xaf),(0,0x80),(0,0x4100,0xfffd,0xffff)):
                    r=run(code,call,0x7ccb,bank,sp,ie,0xa5,dest,lo,hi)
                    target,reads,writes,steps,depth=r
                    need(target==hi and reads==list(range(lo,hi)) and writes==[((dest+i)&65535,v) for i,v in enumerate(data)] and depth==2,'inline copy')
                    counts['copy_cases']+=1;counts['copy_code_reads']+=len(reads);counts['copy_xdata_writes']+=len(writes);counts['copy_steps']+=steps
                    digest.update(repr((call,bank,sp,ie,dest,r)).encode())
        need(len(switch_sizes)==6 and counts['copy_cases']==320,'inline inventory')
        # Narrow the allowed inline read region, not original bytes. Must fail.
        try:run(code,0x04fa,0x7ccb,0,0x5f,0,0,0x4100,0x04fd,0x04ff)
        except ValueError as e:need(str(e)=='CODE outside inline table','negative reason');counts['rejected_narrow_range']+=1
        else:raise ValueError('negative range accepted')
    return {'counts':dict(sorted(counts.items())),'switch_key_counts':switch_sizes,'trace_sha256':digest.hexdigest(),'scope':'original W1 actual local opcode subset; synthetic stack/registers/destination, no target-body or physical XDATA proof'}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('backup',type=Path);a=p.parse_args()
    print(json.dumps(audit(a.archive,a.backup),sort_keys=True))
