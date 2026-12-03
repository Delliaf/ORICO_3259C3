#!/usr/bin/env python3
"""Owner-local static review of one historical No Auto Standby identity only.
No device access, image output, or trial authorization. Report on stdout.
"""
import argparse
import hashlib
import json
from pathlib import Path
import types
import zipfile
import zlib

BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
ZIP='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
PHASE16='1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998'
MANIFEST='386350aab17bc977dacf5e2abd23368581cda1ca'
EXPECTED='03dc56137b38034441e782400dd397e8341d7fa7f3ac0fe050fec2119c717d39'
CODEC='b5acec43035105cb99af4f02c80df14c85ee09f3'
FIELDS=((0,0x3fc),(0x400,0x7fc),(0x1000,0xfffc),(0x10000,0x1fff8),(0x400,0x1fffc))
W1=((0x1000,0xae00),(0x21000,0x2800))
BANKS=(0,0x20000)
# W08.35 pinned projection only; not a new whole-program CODE analysis.
STATIC=((5029,5033),(5539,5543),(6390,6402),(9325,9368),(12051,12055),(13014,13018),(13037,13041),(13113,13117),(13171,13175),(13181,13185),(15895,15899),(15920,15924),(16479,16483),(16502,16506),(18673,18761),(23531,24299),(27655,27659),(35963,35967),(36001,36005),(48562,48842),(49298,49302),(52097,52101),(56949,57205))
LOCAL=((30,34),(22290,22497),(22538,22574),(22648,22691),(22694,22695),(22728,22729),(22732,22788),(23516,23531),(23726,23736),(23737,23747),(23748,23755),(27660,27860),(32143,32252),(48562,48569),(48586,48594),(50132,50174))
CALLS=((0xd6ef,(0x269a,0x594d,0xb8c6,0xcc6b,0xcd5a,0xd0e0,0xd108,0xd49c,0xd7fe),129),(0xd8b3,(0x2440,0x25a1,0x261e,0x2666,0x343d,0x34af,0x3511,0x8658,0x9251),97))
SYNTH={0x59f7,0x5a10,0xab00,0xab1c,0xabff}

def need(ok,msg):
    if not ok: raise ValueError(msg)

def sha(data): return hashlib.sha256(data).hexdigest()
def blob(data): return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
def reverse(x): return int(f'{x:032b}'[::-1],2)
def crc(data,footer=False):
    need(len(data)%4==0,'CRC alignment')
    words=b''.join(data[i:i+4][::-1] for i in range(0,len(data),4))
    return reverse(zlib.crc32(words,0xffffffff if footer else 0)^0xffffffff)^(0x9f364376 if footer else 0)

def verify(data,codec):
    need(len(data)==0x80000,'SPI size')
    need(data[0x10000:0x1fffc]==data[0x30000:0x3fffc],'W2 copies')
    for b,(a,n) in zip(BANKS,W1):
        need(data[b+0x1fff0:b+0x1fff8]==b'EXROMEND','footer marker')
        need(data[b+0x208:b+0x20c]==data[b+0x1fffc:b+0x20000],'mirror')
        for k,(lo,hi) in enumerate(FIELDS):
            need(crc(data[b+lo:b+hi],k==4)==int.from_bytes(data[b+hi:b+hi+4],'big'),'outer checksum')
        encoded=data[a:a+n];decoded=codec.transform(encoded)
        need(codec.verify_inner(decoded) and codec.transform(decoded)==encoded,'inner checksum')

def domain(code):
    def expand(ranges):return {i for a,b in ranges for i in range(a,b)}
    prior=expand(STATIC);need(len(prior)==1515,'static projection count')
    for entry,calls,count in CALLS:
        group=set()
        for pc in calls:
            need(code[pc] in (2,18) and int.from_bytes(code[pc+1:pc+3],'big')==entry and code[pc-4]==0x7e and code[pc-2]==0x7f,'logger prefix')
            start=code[pc-3]*256+code[pc-1]
            group.update(range(start,code.index(0,start)+1))
        need(len(group)==count,'logger projection count');prior|=group
    local=expand(LOCAL);combined=prior|local
    need((len(prior),len(local),len(combined))==(1741,756,2455),'finite union count')
    return combined

def review(raw,manifest,codec):
    need(sha(raw)==BASE and blob(manifest)==MANIFEST,'input or manifest pin mismatch')
    m=json.loads(manifest);need(len(m['edits'])==1 and m['status']=='experimental-not-approved','historical standalone scope')
    e=m['edits'][0];need(e['finding']=='F07' and e['window']=='W2' and e['bank']=='both','scope')
    a=int(e['offset'],16);old=bytes.fromhex(e['expected']);new=bytes.fromhex(e['replacement'])
    need(len(old)==len(new)==3,'standalone edit length')
    verify(raw,codec)
    candidate=bytearray(raw);allowed=set();views=[]
    for b in BANKS:
        p=b+0x10000+a
        need(raw[p:p+len(old)]==old,'original span pin')
        candidate[p:p+len(new)]=new;allowed.update(range(p,p+len(new)))
        for k in (3,4):
            lo,hi=FIELDS[k];candidate[b+hi:b+hi+4]=crc(candidate[b+lo:b+hi],k==4).to_bytes(4,'big')
            allowed.update(range(b+hi,b+hi+4))
        candidate[b+0x208:b+0x20c]=candidate[b+0x1fffc:b+0x20000];allowed.update(range(b+0x208,b+0x20c))
        lo,hi=FIELDS[0];candidate[b+hi:b+hi+4]=crc(candidate[b+lo:b+hi]).to_bytes(4,'big');allowed.update(range(b+hi,b+hi+4))
        finite=domain(raw[b+0x10000:b+0x1df65]);span=set(range(a,a+len(new)))
        changed={i for i in span if old[i-a]!=new[i-a]}
        views.append({'bank':b//0x20000,'finite_domain_size':len(finite),'changed_payload':len(changed),
                      'finite_changed_overlap':len(changed&finite),'finite_reserved_overlap':len(span&finite),
                      'synthetic_changed_overlap':len(changed&SYNTH)})
    verify(candidate,codec)
    changed={i for i,(x,y) in enumerate(zip(raw,candidate)) if x!=y}
    need(sha(candidate)==EXPECTED and len(changed)==38 and changed<=allowed,'standalone packed identity')
    need(all(raw[b+0x400:b+0x10000]==candidate[b+0x400:b+0x10000] for b in BANKS) and raw[0x40000:]==candidate[0x40000:],'configuration/W1/suffix preservation')
    need(all(v['finite_changed_overlap']==v['finite_reserved_overlap']==v['synthetic_changed_overlap']==0 for v in views),'bounded CODE overlap')
    return {'sha256':EXPECTED,'size':len(candidate),'changed_bytes':len(changed),'payload_changed_bytes':sum(v['changed_payload'] for v in views),
            'metadata_changed_bytes':len(changed)-sum(v['changed_payload'] for v in views),'outer_checksums':10,'inner_checksums':2,
            'configuration_w1_suffix_preserved':True,'w2_copies_equal':True,'views':views}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('backup',type=Path);p.add_argument('phase16',type=Path);p.add_argument('manifest',type=Path);a=p.parse_args()
    backup=a.backup.read_bytes();phase=a.phase16.read_bytes();manifest=a.manifest.read_bytes()
    need(sha(backup)==ZIP and sha(phase)==PHASE16,'archive pin mismatch')
    import io
    with zipfile.ZipFile(io.BytesIO(backup)) as z:
        need(z.testzip() is None,'ZIP CRC')
        def member(name):
            rows=[i for i in z.infolist() if i.filename.rsplit('/',1)[-1]==name];need(len(rows)==1,'member uniqueness');return z.read(rows[0])
        raw=member('orico_spi_1.bin');second=member('orico_spi_2.bin');need(raw==second and raw[:512]==member('orico_header.bin'),'two copies/header')
    with zipfile.ZipFile(io.BytesIO(phase)) as z:
        src=z.read('consolidated/remote_snapshot/window1_codec.py');need(blob(src)==CODEC,'codec pin')
    codec=types.ModuleType('pinned_codec');exec(compile(src,'pinned_codec.py','exec'),codec.__dict__)
    first=review(raw,manifest,codec);need(first==review(second,manifest,codec),'repeat disagreement')
    for data,m in ((raw[:-1],manifest),(raw,manifest+b'\n')):
        try:review(data,m,codec)
        except ValueError:pass
        else:raise ValueError('negative pin control escaped')
    print(json.dumps({'schema':1,'baseline_sha256':BASE,'manifest_blob':MANIFEST,'standalone':first,
                      'two_copy_report_match':True,'negative_pin_controls':2,'all_path_code_data_proven':False,
                      'fresh_target_execution':False,'physical_restore_proven':False,'hardware_validated':False,
                      'image_exported':False,'release_approved':False},sort_keys=True,indent=2))
if __name__=='__main__':main()
