#!/usr/bin/env python3
"""Owner-local replay of exact historical Classic EXP05 on bounded DIAG cases.
Recovered C/ASM encodings are verified against historical linked digests;
not a fresh SDCC build, not a physical capacity, IRQ or transport proof.
No device access and no image export.
"""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
import struct
import zipfile
import zlib

BASE = '6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
ZIP = '81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
PHASE16 = '1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998'
VM_SHA = 'ccdee2a467c20ccfee994d16bf9de220640916eda3c1f564d47a0a2e7277d6f8'
EXP05 = 'fdc8c3a37ca91f7629ea8bcb931160a8d6330113a18b540f67b78c49e3582e4f'
DIAG_BLOB = '76fdd9ccd85f0c52f8dba9e7afce2d91bbb8c8d7'
# Explicit scalar projection of the pinned, non-atomic DIAG trial 0.1.9.
# Other contexts deliberately remain unknown unless explicitly synthetic.
OBSERVED = 7814037168
OBSERVED_BYTES = 512
OBSERVED_TABLE = (0x4cfe, 0x4d76)
SEED = 0x52325032
POLY = 0x04c11db7
PERM = (6,21,13,25,8,17,10,4,27,23,19,0,16,2,14,11,5,22,28,7,18,3,20,29,12,26,9,31,15,24,30,1)
FIELDS = ((0,0x3fc),(0x400,0x7fc),(0x1000,0xfffc),(0x10000,0x1fff8),(0x400,0x1fffc))
SPANS = (
    (0x308a, '00f04da8f20bfd35598c58b881f19dad73eca8c54ff9af2694ac030568f29ec4',
     '9ff1eb2ebbc1ff088e156dada9febd183ccd56a357e1fb4a0d4a659dd2624b44',
     '7e3a7f0890355ceef0a3eff02408f582e43ef583e0ff701f90355ce0fca3e0fd903a11e07011a3e0700d90355de0903a13e070030231d4903a08e07007a3e070030230d4023082000000'),
    (0x30d4, '71fa24129669cd9fe561a9b2eebf78134bad7b2069228e907a4edb8209d12948',
     '47bdc92cd9a6f2b679f42da4eb4988d191f2c4818371c3ba56c8a86aca4c8e6c',
     'e54354f86003023082c0f0e54375f078a424fefce5f0344cfd7e0f7f00903a00ee24f450072410f582e08001e4f5f08e82ef13e035f0f5f0ef33ff8c828d83a2e2e095f0ef540192e1ffa3ac82ad831ebe09caefd0f060030230827c0f7d5e903a008c82e09035008d82f01c0dbc09ef7c137d58903a008c82e09035008d82f01c0dbc0fefff7c3a7d087e3ae4243aef02316800'),
)
PATCHES = ((0x20ad,'6008','8008'),(0x20b7,'e540','e543'),(0x6a99,'201a03','026b37'))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def advance(value):
    value <<= 32
    while value.bit_length() > 32:
        value ^= ((1<<32)|POLY) << (value.bit_length()-33)
    return value


def decode(data):
    state = SEED
    out = bytearray()
    for (word,) in struct.iter_unpack('<I', data):
        mask = sum(((state>>i)&1)<<j for i,j in enumerate(PERM))
        out.extend(struct.pack('<I', word^mask))
        state = advance(state)
    return bytes(out)


def inner(data):
    state = SEED
    for (word,) in struct.iter_unpack('<I', data):
        state = advance(state^word)
    return state


def rev(v,n):
    return int(f'{v:0{n}b}'[::-1],2)


REV = bytes(rev(i,8) for i in range(256))
TABLE = []
for i in range(256):
    value = i<<24
    for _ in range(8):
        value = ((value<<1)&0xffffffff) ^ (POLY if value&0x80000000 else 0)
    TABLE.append(value)


def crc(data, footer):
    init = 0 if footer else 0xffffffff
    v = init
    for i in range(0,len(data),4):
        for j in (3,2,1,0):
            v = ((v<<8)&0xffffffff)^TABLE[(v>>24)^REV[data[i+j]]]
    swapped = b''.join(data[i:i+4][::-1] for i in range(0,len(data),4))
    independent = rev(zlib.crc32(swapped, rev(init,32)^0xffffffff)^0xffffffff,32)
    require(v==independent, 'outer CRC disagreement')
    return v ^ (0x9f364376 if footer else 0)


def verify(raw):
    require(len(raw)==0x80000, 'SPI size')
    for bank,n in ((0,0xae00),(0x20000,0x2800)):
        encoded = raw[bank+0x1000:bank+0x1000+n]
        d = decode(encoded)
        require(decode(d)==encoded and inner(d[:-4])==int.from_bytes(d[-4:],'little'),'W1 codec/checksum')
        require(raw[bank+0x1fff0:bank+0x1fff8]==b'EXROMEND','footer marker')
        for i,(lo,hi) in enumerate(FIELDS):
            require(crc(raw[bank+lo:bank+hi],i==4)==int.from_bytes(raw[bank+hi:bank+hi+4],'big'),'outer checksum')
        require(raw[bank+0x208:bank+0x20c]==raw[bank+0x1fffc:bank+0x20000],'mirror')
    require(raw[0x10000:0x1fffc]==raw[0x30000:0x3fffc],'W2 copies')


def load(path):
    require(sha(path.read_bytes())==ZIP,'archive hash')
    with zipfile.ZipFile(path) as z:
        def read(name):
            members=[n for n in z.namelist() if n.rsplit('/',1)[-1]==name]
            require(len(members)==1,'ZIP member')
            return z.read(members[0])
        raw=read('orico_spi_1.bin')
        require(raw==read('orico_spi_2.bin') and raw[:512]==read('orico_header.bin') and sha(raw)==BASE,'baseline')
    verify(raw)
    return raw


def recover(raw):
    require(sha(raw)==BASE,'baseline')
    out=bytearray(raw)
    allowed=set()
    for bank in (0x10000,0x30000):
        for addr,old,new in PATCHES:
            a,b=bytes.fromhex(old),bytes.fromhex(new)
            require(raw[bank+addr:bank+addr+len(a)]==a,'original patch bytes')
            out[bank+addr:bank+addr+len(a)]=b
            allowed.update(range(bank+addr,bank+addr+len(a)))
        for addr,old,digest,encoded in SPANS:
            new=bytes.fromhex(encoded)
            require(sha(new)==digest and sha(raw[bank+addr:bank+addr+len(new)])==old,'span digest')
            out[bank+addr:bank+addr+len(new)]=new
            allowed.update(range(bank+addr,bank+addr+len(new)))
    for bank in (0,0x20000):
        for i in (3,4):
            lo,hi=FIELDS[i]
            out[bank+hi:bank+hi+4]=crc(out[bank+lo:bank+hi],i==4).to_bytes(4,'big')
            allowed.update(range(bank+hi,bank+hi+4))
        out[bank+0x208:bank+0x20c]=out[bank+0x1fffc:bank+0x20000]
        out[bank+0x3fc:bank+0x400]=crc(out[bank:bank+0x3fc],False).to_bytes(4,'big')
        allowed.update(range(bank+0x208,bank+0x20c));allowed.update(range(bank+0x3fc,bank+0x400))
    diff={i for i,(a,b) in enumerate(zip(raw,out)) if a!=b}
    require(diff<=allowed and len(diff)==418 and sha(out)==EXP05,'historical exact image')
    verify(out)
    return bytes(out)


class Strict(dict):
    def get(self,a,default=None):
        require(a in self,f'unobserved XDATA read {a:04x}')
        return self[a]


def vm_class(archive):
    require(sha(archive.read_bytes())==PHASE16,'Phase16 archive')
    with zipfile.ZipFile(archive) as z:
        s=z.read('phase11/vm_reset.py')
    require(sha(s)==VM_SHA,'VM source pin')
    s=s.decode()
    # Explicit bounded extension: terminal PC set, DEC Rn, SUBB A,direct.
    # The base VM models a separate abstract carry/stack, not parity/PSW/IRQ.
    replacements=(
        ("if at==stop:return ('stop',at)","if at in stop:return ('stop',at)"),
        ("elif 0x08<=op<=0x0f:self.setr(op-8,self.r(op-8)+1)",
         "elif 0x08<=op<=0x0f:self.setr(op-8,self.r(op-8)+1)\n            elif 0x18<=op<=0x1f:self.setr(op-0x18,self.r(op-0x18)-1)"),
        ("elif op==0x94:v=self.a-b()-self.c;self.a=v;self.c=int(v<0)",
         "elif op==0x94:v=self.a-b()-self.c;self.a=v;self.c=int(v<0)\n            elif op==0x95:v=self.a-self.get(b())-self.c;self.a=v;self.c=int(v<0)"),
    )
    for old,new in replacements:
        require(s.count(old)==1,'VM extension precondition')
        s=s.replace(old,new)
    ns={};exec(compile(s,'pinned_vm_exp05.py','exec'),ns)
    return ns['VM']


def execute(VM,code,rb,idx,lba,count,tables):
    ram={0x3558+i:0xa5 for i in range(12)}
    ram.update({0x3a08+i:v for i,v in enumerate(lba.to_bytes(8,'big')+count.to_bytes(4,'big'))})
    for ctx,n in tables.items():
        ram.update({0x4cfe+0x78*ctx+i:v for i,v in enumerate(n.to_bytes(6,'little'))})
    v=VM(code,ram,{0xd0:rb<<3,0x86:0,0x81:0x6f,0x43:idx,0xf0:0xa7})
    v.x=Strict(v.x)
    result=v.run(0x308a,{0x3082,0x3168,0x31d4},limit=512)
    require(result[0]=='stop' and not v.stack and not v.ret and v.get(0xf0)==0xa7,'terminal stack/B')
    return result[1],v


def classify(VM,code,rb,idx,lba,count,tables):
    end,v=execute(VM,code,rb,idx,lba,count,tables)
    consult=bool(count and lba>>48==0 and idx<8)
    if consult:
        require(idx in tables,'unseeded oracle context')
    valid=consult and lba<tables[idx] and count<=tables[idx]-lba
    expected=0x31d4 if not count else 0x3168 if valid else 0x3082
    require(end==expected,'arithmetic/terminal oracle')
    reads=[a for a in v.reads if 0x4cfe<=a<=0x4cfe+0x78*7+5]
    require(reads==([0x4cfe+0x78*idx+i for i in range(6)] if consult else []),'selected capacity reads')
    if valid:
        require(int.from_bytes(bytes(v.x[0x355e+i] for i in range(6)),'little')==lba,'LBA output')
        require(int.from_bytes(bytes(v.x[0x3558+i] for i in range(4)),'little')==count,'count output')
    else:
        require(all(v.x[0x3558+i]==0xa5 for i in range(12) if i not in (4,5)),'rejected range output modified')
    return ('zero' if not count else 'accepted' if valid else 'rejected'),consult


def evaluate(raw,phase16):
    packed=recover(raw);VM=vm_class(phase16)
    counts={'observed':{},'synthetic_unequal':{},'synthetic_stale_zero':{},'invalid_index':{}}
    original_nonzero_beyond_observed=0; unknown_rejected=0; mutants=[];total=0
    n=OBSERVED
    lbas=(0,1,n-2,n-1,n,n+1,(1<<48)-1,(1<<48)+n-1)
    sizes=(0,1,2,32768,0xffffffff)
    for base in (0x10000,0x30000):
        stock=raw[base:base+0xdf65];code=packed[base:base+0xdf65]
        for rb,idx,lba,count in itertools.product(range(4),(0,1),lbas,sizes):
            old,v=execute(VM,stock,rb,idx,lba,count,{0:n,1:n})
            require(old==(0x3168 if count else 0x31d4),'stock terminal')
            require(not any(a in range(0x4cfe,0x4d04) or a in range(0x4d76,0x4d7c) for a in v.reads),'stock capacity read')
            original_nonzero_beyond_observed+=bool(count and (lba>=n or count>n-lba))
            for label,tables in (('observed',{0:n,1:n}),('synthetic_unequal',{0:n,1:n-1}),('synthetic_stale_zero',{0:n,1:0})):
                outcome,consult=classify(VM,code,rb,idx,lba,count,tables)
                d=counts[label];d[outcome]=d.get(outcome,0)+1;d['table_consulted']=d.get('table_consulted',0)+consult;total+=1
        for rb,idx,count in itertools.product(range(4),(8,255),(0,1)):
            outcome,consult=classify(VM,code,rb,idx,n-1,count,{0:n,1:n})
            d=counts['invalid_index'];d[outcome]=d.get(outcome,0)+1;d['table_consulted']=d.get('table_consulted',0)+consult;total+=1
        for rb,idx in itertools.product(range(4),range(2,8)):
            try:
                execute(VM,code,rb,idx,n-1,1,{0:n,1:n})
            except ValueError as exc:
                require('unobserved XDATA read' in str(exc),'wrong unknown failure');unknown_rejected+=1
            else:
                raise ValueError('unknown context not rejected by strict fixture')
        # Mutation of extracted view only, no CRC-valid image claim.
        for addr,expected,replacement,idx,lba,count,tables in (
            (0x30d8,0x60,0x70,0,n-1,1,{0:n,1:n}),
            (0x30e0,0x43,0x40,1,n-1,1,{0:n,1:n-1}),
            (0x312a,0x60,0x70,0,n-1,1,{0:n,1:n}),
        ):
            m=bytearray(code);require(m[addr]==expected,'mutation byte');m[addr]=replacement
            try:
                classify(VM,m,0,idx,lba,count,tables)
            except ValueError:
                mutants.append(f'{base:05x}:{addr:04x}')
            else:
                raise ValueError('mutant survived')
    return {'baseline_sha256':BASE,'classic_exp05_sha256':EXP05,'changed_bytes':418,'outer_checksums':10,'inner_checksums':2,
            'observed_blocks':n,'observed_logical_bytes':OBSERVED_BYTES,'diag_source_blob':DIAG_BLOB,'fixture_atomic':False,
            'original_nonzero_beyond_observed_count':original_nonzero_beyond_observed,'candidate_cases':total,'results':counts,
            'unknown_context_fixture_traps':unknown_rejected,'extracted_view_mutants_rejected':mutants,
            'fresh_compilation':False,'joint_exp05_replayed':False,'hardware_validated':False,'release_approved':False,
            'actual_capacity_freshness_or_mapping_proven':False,'host_error_completion_proven':False,'image_exported':False}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('baseline',type=Path);p.add_argument('phase16',type=Path);a=p.parse_args()
    print(json.dumps(evaluate(load(a.baseline),a.phase16),sort_keys=True,indent=2))
