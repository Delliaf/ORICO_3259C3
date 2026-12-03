#!/usr/bin/env python3
"""Recover exact W08.17 W1-only candidates and test denied writes offline.
No compiler, no hardware, no image export; not a replacement for SDCC/uCsim.
"""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
import struct
import zipfile
import zlib

BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
ZIP='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
SEED=0x52325032
POLY=0x04c11db7
PERM=(6,21,13,25,8,17,10,4,27,23,19,0,16,2,14,11,5,22,28,7,18,3,20,29,12,26,9,31,15,24,30,1)
# Independently encoded from published w1_init.c, then checked against the
# previous SDCC-linked hashes, not treated as fresh compiler output.
REGISTRY=(
 (0xacd0,0x93ab,'74ab90e792f0a374f1f022','788e6d4f15510e0f4d1a45c9fb2d4c8a4c2f91bca7fc6de3cc40fd96b8d1451e','bb132bde30a7627d71d302ad494537b546e6af879e291f876088125762dafdd7','72b9f6fc01a8947524e83dfcae737d1c80e78168c5e13346ef0661d1dbc07ba8',((0xe792,0xab),(0xe793,0xf1))),
 (0xa999,0x93ae,'743290f69df074fa90f69ff074aa90e7c2f0a3748df022','18c0926caf7fb8385f9b364658046c41593903475aaea8a13165fa51d70b2414','2f1a53554f307686c92e0a2a2682282bcd39dae7588b0a4f214355de26914f3f','458668d79efc79399489a8cbcf61cbd3abb14f1c369b176fd7967010f243e6db',((0xf69d,0x32),(0xf69f,0xfa),(0xe7c2,0xaa),(0xe7c3,0x8d))),
 (0xa5d4,0x93a5,'7fd97ee78f2d8e2cee90e7ddf0a3eff0ee90e7dbf0a3eff074ad90e7d9f0a374a0f022','7d5311ed75ced4ad393459682b8cd153100503e6aab4bde4539d72fed24159aa','24d92d858fe6c748e93500ba44ae916a72a1d583202c7c1195ce8e087bb92c3f','6c37335a644af51b51f2cfe0ba271008b6a1459a853b8af3aabbbb2f7fe9b3ab',((0xe7dd,0xe7),(0xe7de,0xd9),(0xe7db,0xe7),(0xe7dc,0xd9),(0xe7d9,0xad),(0xe7da,0xa0))),
)
COMBINED='28d8c8134553b1d1d6a7e21eb538400828b03d34878009e51d64360bf8a05f3d'
FIELDS=((0,0x3fc),(0x400,0x7fc),(0x1000,0xfffc),(0x10000,0x1fff8),(0x400,0x1fffc))
def require(ok,message):
    if not ok:raise ValueError(message)
def sha(b):return hashlib.sha256(b).hexdigest()
def advance(v):
    v <<=32
    while v.bit_length()>32:v^=((1<<32)|POLY)<<(v.bit_length()-33)
    return v
def inner(b):
    v=SEED
    for (n,) in struct.iter_unpack('<I',b):v=advance(v^n)
    return v
def transform(b):
    v=SEED;out=bytearray()
    for (n,) in struct.iter_unpack('<I',b):
        mask=sum(((v>>i)&1)<<j for i,j in enumerate(PERM))
        out.extend(struct.pack('<I',n^mask));v=advance(v)
    return bytes(out)
def rev(v,n):return int(f'{v:0{n}b}'[::-1],2)
REV=bytes(rev(i,8) for i in range(256))
TABLE=[]
for i in range(256):
    v=i<<24
    for _ in range(8):v=((v<<1)^(POLY if v&0x80000000 else 0))&0xffffffff
    TABLE.append(v)
def outer(b,footer):
    init=0 if footer else 0xffffffff
    v=init
    for i in range(0,len(b),4):
        for j in (3,2,1,0):v=((v<<8)&0xffffffff)^TABLE[(v>>24)^REV[b[i+j]]]
    swapped=b''.join(b[i:i+4][::-1] for i in range(0,len(b),4))
    z=rev(zlib.crc32(swapped,rev(init,32)^0xffffffff)^0xffffffff,32)
    require(v==z,'outer CRC disagreement')
    return v^(0x9f364376 if footer else 0)
def verify(raw):
    require(len(raw)==0x80000,'image size')
    for p,n in ((0,0xae00),(0x20000,0x2800)):
        d=transform(raw[p+0x1000:p+0x1000+n]);require(inner(d[:-4])==int.from_bytes(d[-4:],'little'),'inner CRC')
        require(raw[p+0x1fff0:p+0x1fff8]==b'EXROMEND','footer marker')
        for i,(a,b) in enumerate(FIELDS):require(outer(raw[p+a:p+b],i==4)==int.from_bytes(raw[p+b:p+b+4],'big'),'outer CRC')
        require(raw[p+0x208:p+0x20c]==raw[p+0x1fffc:p+0x20000],'mirror')
    require(raw[0x10000:0x1fffc]==raw[0x30000:0x3fffc],'W2 copies')
def load(path):
    require(sha(path.read_bytes())==ZIP,'ZIP hash')
    with zipfile.ZipFile(path) as z:
        def read(name):
            names=[n for n in z.namelist() if n.rsplit('/',1)[-1]==name];require(len(names)==1,'ZIP member');return z.read(names[0])
        raw=read('orico_spi_1.bin');require(raw==read('orico_spi_2.bin') and raw[:512]==read('orico_header.bin') and sha(raw)==BASE,'baseline')
    verify(raw);return raw

def pack(raw,code):
    out=bytearray(raw);out[0x1000:0xbe00]=transform(code+inner(code).to_bytes(4,'little'))
    for i in (2,4):
        a,b=FIELDS[i];out[b:b+4]=outer(out[a:b],i==4).to_bytes(4,'big')
    out[0x208:0x20c]=out[0x1fffc:0x20000];out[0x3fc:0x400]=outer(out[:0x3fc],False).to_bytes(4,'big')
    verify(out)
    require(out[0x400:0x1000]==raw[0x400:0x1000] and out[0xbe00:0xfffc]==raw[0xbe00:0xfffc] and out[0x10000:0x1fffc]==raw[0x10000:0x1fffc] and out[0x20000:]==raw[0x20000:],'unrelated image bytes changed')
    return bytes(out)

def run(code,caller,rb,sp,seed,ea,deny=None):
    """Strict narrow 8051 instruction subset, actual LCALL/RET stack.
    Denied logical XDATA write is an explicit terminal boundary, not a physical fault model.
    """
    ir=bytearray((seed*19+i*37)&255 for i in range(256));sf=bytearray((seed*31+i*17)&255 for i in range(128))
    def get(a):return ir[a] if a<128 else sf[a-128]
    def put(a,v):
        if a<128:ir[a]=v&255
        else:sf[a-128]=v&255
    def parity():put(0xd0,(get(0xd0)&254)|(get(0xe0).bit_count()&1))
    def push(v):put(0x81,get(0x81)+1);ir[get(0x81)]=v&255
    def pop():v=ir[get(0x81)];put(0x81,get(0x81)-1);return v
    def dp():return get(0x82)|(get(0x83)<<8)
    def setdp(v):put(0x82,v);put(0x83,v>>8)
    put(0xd0,(get(0xd0)&0xe6)|(rb<<3));put(0x81,sp);put(0xa8,(get(0xa8)&0x7f)|(ea<<7));put(0x86,0);parity()
    initial=bytes(ir);pc=caller;writes=[];steps=0;peak=sp
    def byte():
        nonlocal pc
        v=code[pc];pc+=1;return v
    for _ in range(64):
        if pc==caller+3:return ('ret',bytes(ir),bytes(sf),tuple(writes),None,steps,peak,initial)
        op=byte()
        if op==0x12:
            h=byte();l=byte();push(pc);push(pc>>8);pc=h*256+l
        elif op==0x22:hi=pop();pc=(hi<<8)|pop()
        elif op==0x90:h=byte();setdp(h*256+byte())
        elif op==0x74:put(0xe0,byte())
        elif op==0xa3:setdp(dp()+1)
        elif op==0xf0:
            pair=(dp(),get(0xe0))
            if len(writes)==deny:return ('denied',bytes(ir),bytes(sf),tuple(writes),pair,steps,peak,initial)
            writes.append(pair)
        elif 0x78<=op<=0x7f:put(rb*8+op-0x78,byte())
        elif 0x88<=op<=0x8f:put(byte(),get(rb*8+op-0x88))
        elif 0xe8<=op<=0xef:put(0xe0,get(rb*8+op-0xe8))
        else:raise ValueError(f'unsupported opcode {op:02x}')
        parity();steps+=1;peak=max(peak,get(0x81))
    raise ValueError('step limit')

def evaluate(raw):
    stock=transform(raw[0x1000:0xbe00])[:-4];mod=bytearray(stock);profiles={}
    for entry,caller,encoded,orig,digest,expected,trace in REGISTRY:
        b=bytes.fromhex(encoded);require(sha(b)==digest and sha(stock[entry:entry+len(b)])==orig,'body hash')
        require(stock[caller:caller+3]==bytes((0x12,entry>>8,entry&255)),'caller')
        solo=bytearray(stock);solo[entry:entry+len(b)]=b;img=pack(raw,solo)
        require(sha(img)==expected,'previous single profile digest');profiles[f'{entry:04X}']={'sha256':sha(img),'changed_bytes':sum(a!=b for a,b in zip(raw,img))}
        mod[entry:entry+len(b)]=b
    img=pack(raw,mod);require(sha(img)==COMBINED,'previous combined digest')
    require(pack(raw,stock)==raw,'no-op');require(pack(raw,mod)==img,'repeat')
    new=transform(img[0x1000:0xbe00])[:-4];require(new==mod,'decoded candidate')
    normal=faults=steps=0;mutants=[]
    for entry,caller,encoded,orig,digest,expected,trace in REGISTRY:
        for rb,sp,seed,ea in itertools.product(range(4),(0x5f,0x6f,0x9f,0xfd),range(32),(0,1)):
            for deny in [None,*range(len(trace))]:
                a=run(stock,caller,rb,sp,seed,ea,deny);b=run(new,caller,rb,sp,seed,ea,deny)
                require(a==b,'state or ordered write mismatch');steps+=a[5]
                require(a[6]==sp+2,'stack peak')
                if deny is None:
                    require(a[0]=='ret' and a[3]==trace and a[2][1]==sp,'return oracle');normal+=1
                else:
                    require(a[0]=='denied' and a[3]==trace[:deny] and a[4]==trace[deny] and a[2][1]==sp+2,'fault oracle');faults+=1
        bad=bytearray(new);bad[entry+1]^=1;bad_img=pack(raw,bad);bad_dec=transform(bad_img[0x1000:0xbe00])[:-4]
        require(run(bad_dec,caller,0,0x5f,0,0)[3]!=trace,'CRC-valid mutant escaped');mutants.append(f'{entry:04X}')
    return {'profiles':profiles,'combined_sha256':sha(img),'changed_bytes':sum(a!=b for a,b in zip(raw,img)),
            'normal_pairs':normal,'denied_write_pairs':faults,'retired_instructions_each':steps,
            'crc_valid_mutants_rejected':mutants,'outer_checksums':10,'inner_checksums':2,
            'configuration_preserved':True,'fresh_sdcc_run':False,'ucsim_run':False,
            'physical_fault_behavior_proven':False,'hardware_validated':False,'release_approved':False,'image_exported':False}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('baseline',type=Path);a=p.parse_args()
    print(json.dumps(evaluate(load(a.baseline)),sort_keys=True,indent=2))
