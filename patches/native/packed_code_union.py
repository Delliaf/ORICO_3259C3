#!/usr/bin/env python3
"""Owner-local independent packed-image CODE overlap screen. No image output.

Uses pinned finite projections and exact profile digests, not all-path analysis.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import types
import zipfile
import zlib

BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
BACKUP='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
ARCHIVE='1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998'
W1=((0x1000,0xae00),(0x21000,0x2800))
W2=(0x10000,0x30000)
FIELDS=((0,0x3fc),(0x400,0x7fc),(0x1000,0xfffc),(0x10000,0x1fff8),(0x400,0x1fffc))
CODE_SHA=('1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac','dcbb5c96115da314c6f8b9cc217b667b3a3bc40b630dfef61c953a703bf52fac','2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54')
# Exact finite W2 catalog projection from the five W01 CSV pins in W07
# code_data_audit.py (c41c1d4342e5fafadf3b654d4e269aedc53a8977).
STATIC=((5029,5033),(5539,5543),(6390,6402),(9325,9368),(12051,12055),(13014,13018),(13037,13041),(13113,13117),(13171,13175),(13181,13185),(15895,15899),(15920,15924),(16479,16483),(16502,16506),(18673,18761),(23531,24299),(27655,27659),(35963,35967),(36001,36005),(48562,48842),(49298,49302),(52097,52101),(56949,57205))
# W07 pointer-witness-audit-results.json feb8daadc98ca997fb351910bb2a53d8cd1c0c1c.
LOCAL=((30,34),(22290,22497),(22538,22574),(22648,22691),(22694,22695),(22728,22729),(22732,22788),(23516,23531),(23726,23736),(23737,23747),(23748,23755),(27660,27860),(32143,32252),(48562,48569),(48586,48594),(50132,50174))
SYNTH={0x59f7,0x5a10,0xab00,0xab1c,0xabff}
CALLS=((0xd6ef,(0x269a,0x594d,0xb8c6,0xcc6b,0xcd5a,0xd0e0,0xd108,0xd49c,0xd7fe),129),(0xd8b3,(0x2440,0x25a1,0x261e,0x2666,0x343d,0x34af,0x3511,0x8658,0x9251),97))
# W05 exact manifest projections (W05 commit e937439); W08.25/26 registered
# EXP05 and linked module hashes. Repack must match exact registered SPI SHA.
E02=((0x20ad,'6008','8008'),(0x20b7,'e540','e543'),(0x6a99,'201a03','026b37'))
R1=E02+((0x3e45,'5401','5400'),)
R2=R1+((0x0a9f,'540e','540f'),(0x3e3b,'7401','7400'),(0x3e63,'5401','5400'))
E1=R1+((0xabff,'9069207401F0E4F07F0112DCC3907096E0FFA3E0FD12A178','12DDEF7F0112DCC3907096E0FFA3E0FDEF54A160CC12A178'),)
E2=R1+((0xabff,'9069207401F0E4F07F0112DCC3907096E0FFA3E0FD12A178','12DDEF7F0112DCC3907096E0FFA3E0FD12A178E54260CAEF'),)
EXP05=(
(0x308a,'00f04da8f20bfd35598c58b881f19dad73eca8c54ff9af2694ac030568f29ec4','9ff1eb2ebbc1ff088e156dada9febd183ccd56a357e1fb4a0d4a659dd2624b44','7e3a7f0890355ceef0a3eff02408f582e43ef583e0ff701f90355ce0fca3e0fd903a11e07011a3e0700d90355de0903a13e070030231d4903a08e07007a3e070030230d4023082000000'),
(0x30d4,'71fa24129669cd9fe561a9b2eebf78134bad7b2069228e907a4edb8209d12948','47bdc92cd9a6f2b679f42da4eb4988d191f2c4818371c3ba56c8a86aca4c8e6c','e54354f86003023082c0f0e54375f078a424fefce5f0344cfd7e0f7f00903a00ee24f450072410f582e08001e4f5f08e82ef13e035f0f5f0ef33ff8c828d83a2e2e095f0ef540192e1ffa3ac82ad831ebe09caefd0f060030230827c0f7d5e903a008c82e09035008d82f01c0dbc09ef7c137d58903a008c82e09035008d82f01c0dbc0fefff7c3a7d087e3ae4243aef02316800'))
MODULES=(
('W2',0xa178,'da73a31da0b7cef100e0e7ec28cd90087d744b7a15aac40c6b2c227a615e3ebd','23395c8c7a8633547f31b3a0720baf6e44bfa5946a60e2869f456d1f2a414c9e','ef30e7047f2c804a30e5047f26804320e00502a1d0803eed30e7047f2b803330e60b3002047f1580297f23802530e5047f20801e30e4047f03801730e3047f27801030e2047f28800930e1047f0180027f2e02a1cd'),
('W2',0xc685,'8d87487da0914832826a33ee9a19b442ebec207e21238a833f4598402236fe64','e11917639948f6b46db153236df981bc2e357ae1ce7567ef00d00f7d74b0bf3b','904b00e0e5e060037f0022a3e0e5e060037f0122a3e0e5e060037f0222a3e060037f03227fff22'),
('W2',0xca3c,'80cc68cf60a6b4003aad7264604abea1c2d6310cc963cd8aea3ea9dfc72a6ced','0c9b6c767ff9eb9e67dec29a5dd9bdf8c61bb2a5d63cd850b2258c04004b292b','904c07e07010a3e0700ca3e07008a3e070047f0080027f017e00ef24ffb322000000'),
('W2',0xcaa2,'80cc68cf60a6b4003aad7264604abea1c2d6310cc963cd8aea3ea9dfc72a6ced','0c9b6c767ff9eb9e67dec29a5dd9bdf8c61bb2a5d63cd850b2258c04004b292b','904c07e07010a3e0700ca3e07008a3e070047f0080027f017e00ef24ffb322000000'),
('W1',0xacd0,'788e6d4f15510e0f4d1a45c9fb2d4c8a4c2f91bca7fc6de3cc40fd96b8d1451e','bb132bde30a7627d71d302ad494537b546e6af879e291f876088125762dafdd7','74ab90e792f0a374f1f022'),
('W1',0xa999,'18c0926caf7fb8385f9b364658046c41593903475aaea8a13165fa51d70b2414','2f1a53554f307686c92e0a2a2682282bcd39dae7588b0a4f214355de26914f3f','743290f69df074fa90f69ff074aa90e7c2f0a3748df022'),
('W1',0xa5d4,'7d5311ed75ced4ad393459682b8cd153100503e6aab4bde4539d72fed24159aa','24d92d858fe6c748e93500ba44ae916a72a1d583202c7c1195ce8e087bb92c3f','7fd97ee78f2d8e2cee90e7ddf0a3eff0ee90e7dbf0a3eff074ad90e7d9f0a374a0f022'))
PROFILES=(
('original-reference',(),False,(),BASE,0),
('classic-exp02',E02,False,(),'59ce311be3970c4bd88a217ad13b94cb25a6c3b8f2828f7e4d8ec0c0095b8d47',42),
('classic-r1',R1,False,(),'015f006652e1de8135850acb1113c5889b7ae01477aabd80386ffa0decab7491',44),
('classic-r2',R2,False,(),'b7848fadc4d1620a6ff61d0ad816d602d3cd7c078b6b996825b4a5b0c9b59dcf',50),
('classic-e1',E1,False,(),'ad888728b9c9a82fc9f1be73b992107f18f84c2c0fbf96b48ce41d1dd65e7801',84),
('classic-e2',E2,False,(),'50ea61e565d2e8254dd19248fcd10e4d38a24051a568a2ca826529add0211ee3',90),
('classic-exp05',E02,True,(),'fdc8c3a37ca91f7629ea8bcb931160a8d6330113a18b540f67b78c49e3582e4f',418),
('w1-only',(),False,(4,5,6),'28d8c8134553b1d1d6a7e21eb538400828b03d34878009e51d64360bf8a05f3d',61),
('hybrid-exp05',E02,True,(0,1,2,3),'8085893d8bc479b86726979b8b515c8238fa3c901c01291ad0aac34824ad672f',680),
('joint-exp05',E02,True,tuple(range(7)),'9c7c2fc197fa4736a3960abdde168f5a13628629eb639abc9578b10f9b858c50',729))


def need(ok,msg):
    if not ok: raise ValueError(msg)


def sha(data): return hashlib.sha256(data).hexdigest()
def union(ranges): return {x for a,b in ranges for x in range(a,b)}
def diff(a,b):
    need(len(a)==len(b),'diff extent')
    return {i for i,(x,y) in enumerate(zip(a,b)) if x!=y}


def module(z,path):
    m=types.ModuleType(path);m.__file__=path
    exec(compile(z.read(path),path,'exec'),m.__dict__)
    return m


def reverse(v,n): return int(f'{v:0{n}b}'[::-1],2)


def crc(data,footer):
    # Independent zlib formulation from verified W08.25 CRC algebra.
    need(len(data)%4==0,'CRC alignment')
    swapped=b''.join(data[i:i+4][::-1] for i in range(0,len(data),4))
    return reverse(zlib.crc32(swapped,0xffffffff if footer else 0)^0xffffffff,32)^(0x9f364376 if footer else 0)


def views(raw,codec):
    return [codec.transform(raw[a:a+n]) for a,n in W1]+[raw[a:a+0xdf65] for a in W2]


def verify(raw,codec):
    need(len(raw)==0x80000,'SPI extent')
    v=views(raw,codec)
    for i,base in enumerate((0,0x20000)):
        a,n=W1[i]
        need(codec.verify_inner(v[i]) and codec.transform(v[i])==raw[a:a+n],'inner/roundtrip')
        need(raw[base+0x1fff0:base+0x1fff8]==b'EXROMEND','footer marker')
        need(raw[base+0x208:base+0x20c]==raw[base+0x1fffc:base+0x20000],'mirror')
        for k,(lo,hi) in enumerate(FIELDS):
            need(crc(raw[base+lo:base+hi],k==4)==int.from_bytes(raw[base+hi:base+hi+4],'big'),'outer checksum')
    need(raw[0x10000:0x1fffc]==raw[0x30000:0x3fffc],'W2 copies')
    return v


def graph(code,listing,decoder):
    g={};seen=set()
    for line in listing.decode().splitlines():
        line=line.split(';',1)[0].strip()
        if not line: continue
        m=re.fullmatch(r'([0-9A-F]{4}): (.+)',line);need(m is not None,'listing row')
        pc=int(m[1],16);text=m[2]
        if text.startswith('.db '):
            data=bytes.fromhex(text[4:]);n=len(data);need(code[pc:pc+n]==data,'listing data')
        else:
            n,t,target=decoder.dec(code,pc);need(t==text and pc+n<=len(code)-4,'listing instruction')
            g[pc]=(n,t,target)
        cells=set(range(pc,pc+n));need(n>0 and not cells&seen,'listing overlap');seen|=cells
    return g


def incoming(g,entry):
    return {p for p,(_,t,d) in g.items() if d==entry and t.split()[0] in ('LCALL','ACALL','LJMP','AJMP')}


def literal(code,g,pc):
    if pc<4 or pc-4 not in g or pc-2 not in g:return None
    if g[pc-4][0]!=2 or g[pc-2][0]!=2 or code[pc-4]!=0x7e or code[pc-2]!=0x7f:return None
    return code[pc-3]*256+code[pc-1]


def string_set(code,start):
    need(0<=start<len(code),'logger pointer');end=code.index(0,start)+1
    return set(range(start,end))


def w1_domain(code,g,bank):
    # Reconstruct the existing W07 conditional logger/inline/literal sets;
    # no private addresses or strings are included in output.
    code=code[:-4]
    entry,first,second,wrappers=(0x9cea,0x9cfb,0x9d0a,{0x393a,0x3d15,0x6656,0x8564}) if bank==0 else (0x2114,0x2125,0x2134,{0x0369,0x037a})
    targets=[];direct=incoming(g,entry)
    for pc in direct:
        start=literal(code,g,pc)
        if start is not None: targets.append(start)
        else:
            need(pc in wrappers and g[pc][1].startswith('LCALL '),'unresolved known logger caller')
            callers=incoming(g,pc);need(bool(callers),'wrapper callers')
            for call in callers:
                start=literal(code,g,call);need(start is not None,'wrapper literal');targets.append(start)
    need((len(direct),len(targets))==((148,152) if bank==0 else (91,93)),'logger inventory')
    values=set()
    for start in targets:values|=string_set(code,start)
    need(len(values)==(1522 if bank==0 else 1342),'logger union')
    done={first,second}
    if bank==0:
        copy=incoming(g,0x7cb5);switch=incoming(g,0x7ce6)
        need(len(copy)==5 and len(switch)==6,'inline inventory')
        for pc in copy:
            need(code[pc]==0x12 and pc+7 in g and not any(x in g for x in range(pc+3,pc+7)),'copy extent')
            values.update(range(pc+3,pc+7))
        for pc in switch:
            need(code[pc]==0x12,'switch caller');a=q=pc+3;keys=set()
            for _ in range(257):
                need(q+4<=len(code),'switch extent');dest=int.from_bytes(code[q:q+2],'big')
                if dest==0:
                    need(int.from_bytes(code[q+2:q+4],'big') in g,'default entry');q+=4;break
                key=code[q+2];need(key not in keys and dest in g,'switch key/target');keys.add(key);q+=3
            else:raise ValueError('switch terminator')
            need(not any(x in g for x in range(a,q)),'switch data/code overlap');values.update(range(a,q))
        done|={0x7ccd,0x7cec,0x7cf1,0x7cf6,0x7cfa,0x7d03}
    sites={pc for pc in g if code[pc] in (0x83,0x93)}
    need(len(sites)==(16 if bank==0 else 3) and done<=sites,'MOVC inventory')
    for pc in sites-done:
        if pc-4 in g and code[pc-4]==0x90 and code[pc-1]==0xe4 and pc-1 in g:
            base=int.from_bytes(code[pc-3:pc-1],'big');mask=0
        elif pc-3 in g and code[pc-3]==0x90:
            base=int.from_bytes(code[pc-2:pc],'big');mask=code[pc-4] if pc-5 in g and code[pc-5]==0x54 else 255
        else:raise ValueError('literal DPTR prefix')
        values.update((base+i)&65535 for i in range(256) if not i&~mask)
    need(len(values)==(2231 if bank==0 else 1358),'W1 conditional union')
    return values


def w2_domain(code):
    static=union(STATIC);need(len(static)==1515,'static projection count')
    prior=set(static)
    for entry,calls,count in CALLS:
        local=set()
        for pc in calls:
            need(code[pc] in (2,18) and int.from_bytes(code[pc+1:pc+3],'big')==entry and code[pc-4]==0x7e and code[pc-2]==0x7f,'W2 logger prefix')
            local|=string_set(code,code[pc-3]*256+code[pc-1])
        need(len(local)==count,'W2 logger union');prior|=local
    local=union(LOCAL);combined=prior|local
    need((len(prior),len(local),len(local-prior),len(combined))==(1741,756,714,2455),'W2 union reconciliation')
    return prior,local,combined


def reconstruct(raw,original,codec,profile):
    name,small,exp,indices,digest,count=profile
    out=bytearray(raw);v=[bytearray(x) for x in original];reserved=[set() for _ in v]
    def apply(i,a,new,expected):
        span=set(range(a,a+len(new)))
        need(not span&reserved[i] and a+len(new)<=len(v[i])-(4 if i<2 else 0),'edit extent')
        need(sha(v[i][a:a+len(new)])==expected,'original span pin')
        reserved[i]|=span;v[i][a:a+len(new)]=new
    for a,old,new in small:
        need(len(bytes.fromhex(old))==len(bytes.fromhex(new)),'manifest extent')
        for i in (2,3):apply(i,a,bytes.fromhex(new),sha(bytes.fromhex(old)))
    for a,old,linked,code in EXP05 if exp else ():
        new=bytes.fromhex(code);need(sha(new)==linked,'EXP05 linked hash')
        for i in (2,3):apply(i,a,new,old)
    for i in indices:
        window,a,old,linked,code=MODULES[i];new=bytes.fromhex(code);need(sha(new)==linked,'module hash')
        if window=='W1':
            caller=(0x93ab,0x93ae,0x93a5)[i-4]
            need(original[0][caller:caller+3]==bytes([0x12,a>>8,a&255]),'W1 caller pin')
        for j in (0,) if window=='W1' else (2,3):apply(j,a,new,old)
    allowed=set()
    for i,(a,n) in enumerate(W1):
        v[i][-4:]=codec.inner_checksum(v[i][:-4]).to_bytes(4,'little')
        out[a:a+n]=codec.transform(v[i]);allowed.update(a+x for x in reserved[i]);allowed.update(range(a+n-4,a+n))
        out[W2[i]:W2[i]+len(v[i+2])]=v[i+2];allowed.update(W2[i]+x for x in reserved[i+2])
    for base in (0,0x20000):
        for k in (2,3,4):
            lo,hi=FIELDS[k];out[base+hi:base+hi+4]=crc(out[base+lo:base+hi],k==4).to_bytes(4,'big');allowed.update(range(base+hi,base+hi+4))
        out[base+0x208:base+0x20c]=out[base+0x1fffc:base+0x20000];allowed.update(range(base+0x208,base+0x20c))
        out[base+0x3fc:base+0x400]=crc(out[base:base+0x3fc],False).to_bytes(4,'big');allowed.update(range(base+0x3fc,base+0x400))
    need(sha(out)==digest and len(diff(raw,out))==count and diff(raw,out)<=allowed,'registered packed identity '+name)
    actual=verify(out,codec);need(actual==[bytes(x) for x in v],'packed decoded views')
    return actual,reserved


def screen(old,new,reserved,finite,synthetic,tail):
    changed=diff(old,new);checksum={x for x in changed if x>=len(old)-tail} if tail else set()
    payload=changed-checksum
    need(payload<=reserved,'changed outside reservation')
    return {'reserved':len(reserved),'changed_payload':len(payload),'changed_inner_checksum':len(checksum),
            'finite_reserved_overlap':len(reserved&finite),'finite_payload_overlap':len(payload&finite),
            'finite_checksum_overlap':len(checksum&finite),'synthetic_reserved_overlap':len(reserved&synthetic),
            'synthetic_changed_overlap':len(changed&synthetic),'all_path_unknown':True}


def evaluate(backup,archive):
    need(sha(backup.read_bytes())==BACKUP and sha(archive.read_bytes())==ARCHIVE,'archive pins')
    with zipfile.ZipFile(backup) as b,zipfile.ZipFile(archive) as z:
        def read(name):
            members=[n for n in b.namelist() if n.rsplit('/',1)[-1]==name];need(len(members)==1,'member identity');return b.read(members[0])
        raw=read('orico_spi_1.bin');need(raw==read('orico_spi_2.bin') and raw[:512]==read('orico_header.bin') and sha(raw)==BASE,'original identity')
        codec=module(z,'consolidated/remote_snapshot/window1_codec.py');decoder=module(z,'phase2/audit.py')
        old=verify(raw,codec);need(tuple(sha(x) for x in (old[0][:-4],old[1][:-4],old[2]))==CODE_SHA and old[2]==old[3],'logical code identity')
        finite=[]
        for i in (0,1):
            need(old[i]==z.read(f'local_only/decoded_bank{i}.bin'),'archive decode equality')
            g=graph(old[i],z.read(f'phase13/out/bank{i}_W1_LOCAL.asm'),decoder)
            need(len(g)==(20911 if i==0 else 4270),'W1 graph inventory')
            finite.append(w1_domain(old[i],g,i))
        prior,local,combined=w2_domain(old[2]);finite.extend((combined,combined))
        profiles={}
        for p in PROFILES:
            actual,reserved=reconstruct(raw,old,codec,p)
            rows=[screen(a,b,r,f,SYNTH if i>=2 else set(),4 if i<2 else 0) for i,(a,b,r,f) in enumerate(zip(old,actual,reserved,finite))]
            for i in (2,3):
                changed=diff(old[i],actual[i]);rows[i]['prior_payload_overlap']=len(changed&prior);rows[i]['local_payload_overlap']=len(changed&local)
            profiles[p[0]]={'sha256':p[4],'spi_changed_bytes':p[5],'views':dict(zip(('W1b0','W1b1','W2b0','W2b1'),rows))}
        # Explicit positive-hit controls for payload and checksum accounting;
        # no mutated image written or claimed CRC-valid.
        controls=screen(bytes(8),b'\x00\x01\x00\x00\x00\x00\x00\x01',{1},{1,7},{1},4)
        need((controls['finite_payload_overlap'],controls['finite_checksum_overlap'],controls['synthetic_changed_overlap'])==(1,1,1),'positive overlap oracle')
        try:screen(bytes(8),b'\x01'+bytes(7),set(),set(),set(),4)
        except ValueError:pass
        else:raise ValueError('unregistered diff escaped')
        actual_controls=0
        for i in range(4):
            a=min(finite[i] & set(range(len(old[i])-(4 if i<2 else 0))))
            candidate=bytearray(old[i]);candidate[a]^=1
            hit=screen(old[i],candidate,{a},finite[i],set(),4 if i<2 else 0)
            need(hit['finite_payload_overlap']==hit['finite_reserved_overlap']==1,'actual view positive-hit control')
            actual_controls+=1
        return {'schema':1,'baseline_sha256':BASE,'finite_domains':{'W1b0':len(finite[0]),'W1b1':len(finite[1]),'W2_prior':len(prior),'W2_local':len(local),'W2_combined':len(combined),'W2_synthetic_separate':len(SYNTH)},'profiles':profiles,'negative_controls':{'synthetic_positive_overlap':True,'unregistered_diff_rejected':True,'actual_view_positive_hits':actual_controls},'W1_nested_new_targets_included':False,'all_path_code_data_proven':False,'hardware_validated':False,'release_approved':False,'image_exported':False}


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('backup',type=Path);ap.add_argument('archive',type=Path);a=ap.parse_args()
    print(json.dumps(evaluate(a.backup,a.archive),sort_keys=True,indent=2))
