#!/usr/bin/env python3
"""Offline W1 callback pair/consumer interleavings. Not a scheduler or IRQ model."""
import argparse
from collections import Counter, defaultdict
import hashlib
import itertools
import json
from pathlib import Path
import zipfile

ARCHIVE = '1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998'
BACKUP = '81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
RAW = '6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
CODE = ('1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac',
        'dcbb5c96115da314c6f8b9cc217b667b3a3bc40b630dfef61c953a703bf52fac')
JUMPS = ((0xab37,0xab49,0xab5b,0xac2b,0xac3a,0xac49,0xac58),
         (0x2575,0x25f9,0x2613,0x2740))
SCHEDULES = ('WWRR','WRWR','WRRW','RWWR','RWRW','RRWW')
KINDS = {'candidate-code','orphan-code','isolated-ret'}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def decode(raw):
    # Same published W01 codec; separate compact implementation.
    perm = (6,21,13,25,8,17,10,4,27,23,19,0,16,2,14,11,5,22,28,7,18,3,20,29,12,26,9,31,15,24,30,1)
    def advance(state):
        for _ in range(32):
            state = ((state << 1) & 0xffffffff) ^ (0x04c11db7 if state & 0x80000000 else 0)
        return state
    state = 0x52325032
    out = bytearray()
    for pos in range(0,len(raw),4):
        mask = sum(((state >> index) & 1) << bit for index,bit in enumerate(perm))
        out.extend((int.from_bytes(raw[pos:pos+4],'little') ^ mask).to_bytes(4,'little'))
        state = advance(state)
    state = 0x52325032
    for pos in range(0,len(out)-4,4):
        state = advance(state ^ int.from_bytes(out[pos:pos+4],'little'))
    need(state == int.from_bytes(out[-4:],'little'),'inner checksum')
    return bytes(out)


def interleave(writer, reader, old, schedule):
    """Only original MOV direct,#imm and MOV direct,direct prefixes.
    Explicit external interleaving, no interrupt entry/return or target execution.
    """
    need(len(writer)==6 and len(reader)==8 and writer[0]==writer[3]==0x75,'writer opcode')
    hi,lo = writer[1],writer[4]
    need(lo in (0xa2,0xb2) and hi==lo+1,'writer pair')
    need(reader==bytes((0x85,lo,0x82,0x85,hi,0x83,0xe4,0x73)),'reader opcode')
    need(schedule in SCHEDULES,'schedule')
    regs = {lo:old&255,hi:old>>8,0x82:0x55,0x83:0xaa}
    w=r=0
    for op in schedule:
        if op=='W':
            regs[writer[w+1]]=writer[w+2];w+=3
        else:
            regs[reader[r+2]]=regs[reader[r+1]];r+=3
    need(w==r==6,'completed prefixes')
    target=regs[0x82]|(regs[0x83]<<8)
    new=(writer[2]<<8)|writer[5]
    need(regs[lo]|(regs[hi]<<8)==new,'writer result')
    # Reader then CLR A; stop before JMP @A+DPTR. Independent algebra oracle.
    expected={'WWRR':new,'WRWR':(new&0xff00)|(old&255),
              'WRRW':(new&0xff00)|(old&255),'RWWR':(new&0xff00)|(old&255),
              'RWRW':(new&0xff00)|(old&255),'RRWW':old}[schedule]
    need(target==expected,'schedule oracle')
    return target,new


def classify(addr,starts,coverage,size):
    if addr>=size:
        return 'outside-logical-code'
    kind=coverage[addr]
    if kind in KINDS:
        return 'instruction-start' if addr in starts else 'instruction-interior'
    return 'classified-noncode'


def audit(archive, backup):
    need(sha(archive.read_bytes())==ARCHIVE and sha(backup.read_bytes())==BACKUP,'archive identity')
    with zipfile.ZipFile(backup) as z:
        def one(s):
            n=[x for x in z.namelist() if x.endswith(s)]
            need(len(n)==1,'backup member');return z.read(n[0])
        raw=one('orico_spi_1.bin')
        need(len(raw)==524288 and sha(raw)==RAW and raw==one('orico_spi_2.bin') and raw.startswith(one('orico_header.bin')),'baseline')
    output=[]
    with zipfile.ZipFile(archive) as z:
        for b,(base,size) in enumerate(((0x1000,0xae00),(0x21000,0x2800))):
            decoded=decode(raw[base:base+size]);code=decoded[:-4]
            need(decoded==z.read(f'local_only/decoded_bank{b}.bin') and sha(code)==CODE[b],'decoded identity')
            rows=[json.loads(line) for line in z.read(f'phase13/out/bank{b}_lossless_LOCAL.jsonl').splitlines()]
            starts={};coverage=[]
            for row in rows:
                pos=row['offset'];data=bytes.fromhex(row['bytes']);kind=row['kind']
                need(pos==len(coverage) and data and decoded[pos:pos+len(data)]==data,'classification identity')
                coverage.extend([kind]*len(data))
                if kind in KINDS:
                    starts[pos]=len(data)
            need(len(coverage)==len(decoded),'classification coverage')
            producers=defaultdict(list);consumers=defaultdict(list)
            for pos,n in starts.items():
                w=code[pos:pos+6]
                if n==3 and starts.get(pos+3)==3 and len(w)==6 and w[0]==w[3]==0x75 and w[1] in (0xa3,0xb3) and w[4]==w[1]-1:
                    target=(w[2]<<8)|w[5];need(target in starts,'literal target')
                    producers[w[4]].append((pos,target,w))
            for jump in JUMPS[b]:
                p=jump-7;r=code[p:jump+1];lo=r[1]
                need([starts.get(x) for x in (p,p+3,p+6,p+7)]==[3,3,1,1],'reader boundaries')
                need(lo in (0xa2,0xb2) and r==bytes((0x85,lo,0x82,0x85,lo+1,0x83,0xe4,0x73)),'reader bytes')
                consumers[lo].append(r)
            need(sum(map(len,producers.values()))==(81,31)[b] and sum(map(len,consumers.values()))==(7,4)[b],'inventory')
            total=Counter();classes=Counter();schedule_classes=Counter();unique=set();unique_bad=set();pairs=0
            for lo,ps in sorted(producers.items()):
                old_targets=sorted({target for _,target,_ in ps})
                for old,(_,new,w),r,s in itertools.product(old_targets,ps,consumers[lo],SCHEDULES):
                    result,expected_new=interleave(w,r,old,s)
                    need(new==expected_new,'literal result')
                    total[s]+=1
                    if result not in (old,new):
                        category=classify(result,starts,coverage,len(code))
                        classes[category]+=1;schedule_classes[s]+=1;unique.add(result)
                        if category!='instruction-start':unique_bad.add(result)
                pairs+=len(old_targets)
            need(not schedule_classes['WWRR'] and not schedule_classes['RRWW'],'serial control')
            output.append({'bank':b,'literal_producers':sum(map(len,producers.values())),
                           'distinct_pair_targets':pairs,'consumer_prefixes':sum(map(len,consumers.values())),
                           'scenarios':sum(total.values()),'mixed_scenarios':sum(classes.values()),
                           'mixed_by_class':dict(sorted(classes.items())),
                           'mixed_by_schedule':dict(sorted(schedule_classes.items())),
                           'unique_mixed_addresses':len(unique),'unique_mixed_nonentry_addresses':len(unique_bad)})
    return {'banks':output,'scope':'explicit two-writer-byte/two-reader-byte ordering only; no physical interleaving, IRQ, target execution, host control or safety proof'}


def selftest():
    w=bytes.fromhex('75a31275a234');r=bytes.fromhex('85a28285a383e473')
    for s in SCHEDULES:
        target,new=interleave(w,r,0x5678,s)
        need(new==0x1234 and target==({'WWRR':0x1234,'RRWW':0x5678}.get(s,0x1278)),'synthetic result')
    for bad_w,bad_r,bad_s in ((b'\x00'+w[1:],r,'WWRR'),(w,r[:-1]+b'\x22','WWRR'),(w,r,'WRRR')):
        try:interleave(bad_w,bad_r,0,bad_s)
        except ValueError:pass
        else:raise ValueError('negative control accepted')
    need(classify(1,{0:2},['candidate-code']*2,2)=='instruction-interior','interior')
    need(classify(2,{0:2},['candidate-code']*2,2)=='outside-logical-code','bounds')
    print('CALLBACK_INTERLEAVE_SELFTEST_PASS 11 checks')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('archive',type=Path,nargs='?');p.add_argument('backup',type=Path,nargs='?');p.add_argument('--selftest',action='store_true')
    a=p.parse_args()
    if a.selftest:selftest()
    else:
        need(a.archive is not None and a.backup is not None,'private input paths')
        print(json.dumps(audit(a.archive,a.backup),sort_keys=True))
