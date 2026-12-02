#!/usr/bin/env python3
"""Read-only hash-pinned vendor resource and incomplete donor comparison; no I/O to device."""
import argparse, csv, hashlib, json, math, zlib, zipfile
from collections import Counter
from pathlib import Path
from window1_codec import transform, verify_inner
BASELINE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
from w1_flow import decoder, trace
DLL='667b4c24788f397b354bfc6b51dd78a65b39033f3003392962cbdf9e4f3f40d3'
EXE='1b35ac4362b83debc7892702ca3183264811248a04d774d21c0680de7e51bfd6'
DONOR='c65feffa30f9697ae383ecbd4b90514c53f1f8ec8ed2de380abddfff2718d623'
MFG='33a478ea6ad78416aac59aa00dd3a9ac2ba18744066c7e477b5d6d2a7f65b25f'
MP='1d48dc6081383e9567c0ec5f4e244e7ac0503e5d33105bec0e6e9aff0551294c'
OLD_MFG='9c91e0e7f3185b0d592da5b72bcfa18c99b873b5d8f3dcc495a80140d5c47935'
def load_image(path):
    if not zipfile.is_zipfile(path):return Path(path).read_bytes()
    with zipfile.ZipFile(path) as z:
        def unique(s):
            names=[n for n in z.namelist() if n.endswith(s)]
            if len(names)!=1:raise ValueError("missing or ambiguous backup")
            return z.read(names[0])
        a,b,h=map(unique,("orico_spi_1.bin","orico_spi_2.bin","orico_header.bin"))
        if a!=b or not h or a[:len(h)]!=h:raise ValueError("backup mismatch")
        return a
def sha(b):return hashlib.sha256(b).hexdigest()
def checked(b,h):
    if sha(b)!=h:raise ValueError('input SHA mismatch: '+sha(b))
    return b
def crc(b):
    if len(b)%4:raise ValueError('not aligned')
    v=zlib.crc32(b''.join(b[i:i+4][::-1] for i in range(0,len(b),4)))^0xffffffff
    return int(f'{v:032b}'[::-1],2)
def entropy(b):return -sum((n/len(b))*math.log2(n/len(b)) for n in Counter(b).values()) if b else 0

def mfg(b,dec):
    assert len(b)==65536 and b[-16:-8]==b'JMMFGEND'
    expected=int.from_bytes(b[-4:],'big');assert crc(b[:-4])==expected
    c=b[0x200:-16];seeds=[p for p in (0,3,11,19,27,35,43,51,59,67) if c[p]==2]
    nodes,e,s=trace(c,dec,seeds)
    return dict(sha256=sha(b),build=b[0x19:0x1d].decode('ascii'),crc=f'{expected:08X}',reset=f'{int.from_bytes(c[1:3],"big"):04X}',vector_nodes=len(nodes),vector_bytes=sum(x[0] for x in nodes.values()),edges=len(e),stops=dict(Counter(x[1] for x in s)))

def shifted_pages(base,donor):
    # Only observed 0xC00 bytes of each 0x1000 page. Missing bytes are never imputed.
    key=transform(bytes(0x10000));rows=[]
    for p in [0,*range(0x1000,0xc000,0x1000),*range(0x10000,0x1e000,0x1000)]:
        n=0xc00;chunk=donor[p:p+n];reference=base[p+0x400:p+0x1000];same=sum(a==b for a,b in zip(chunk,reference));raw=entropy(chunk)
        decoded=None
        if 0x1000<=p<0xc000:
            k=p-0x1000+0x400;decoded=entropy(bytes(a^b for a,b in zip(chunk,key[k:k+n])))
        rows.append(dict(observed_offset=f'{p:05X}',candidate_logical_offset=f'{p+0x400:05X}',observed_bytes=n,zero_tail=not any(donor[p+n:p+0x1000]),equal_shifted_bytes=same,raw_entropy=round(raw,5),decoded_entropy=None if decoded is None else round(decoded,5)))
    return rows

def main():
    a=argparse.ArgumentParser();a.add_argument('baseline');a.add_argument('vendor_zip');a.add_argument('mptool');a.add_argument('donor_dir');a.add_argument('audit_py');a.add_argument('out');a.add_argument('--extra-donor',action='append',default=[]);x=a.parse_args();out=Path(x.out);out.mkdir(parents=True,exist_ok=True);dec=decoder(x.audit_py)
    base=checked(load_image(x.baseline),BASELINE)
    with zipfile.ZipFile(x.vendor_zip) as z:
        def get(name):
            hits=[n for n in z.namelist() if n.endswith('/'+name)];assert len(hits)==1;return z.read(hits[0])
        dll=checked(get('JMFWUpdateDll.dll'),DLL);exe=checked(get('FwUpdateTool_v1_19_17_6.exe'),EXE)
    mp=checked(Path(x.mptool).read_bytes(),MP)
    new=mfg(checked(dll[0xf94f0:0xf94f0+65536],MFG),dec);old=mfg(checked(mp[0x1cc250:0x1cc250+65536],OLD_MFG),dec)
    dd=Path(x.donor_dir);donor=checked(next(dd.glob('JMS565_fw105.03.01.02*.bin')).read_bytes(),DONOR);rows=shifted_pages(base,donor)
    with (out/'donor_shift.csv').open('w',newline='') as f:w=csv.DictWriter(f,fieldnames=rows[0]);w.writeheader();w.writerows(rows)
    result={'dll_sha256':sha(dll),'exe_sha256':sha(exe),'mfg_4021':new,'mfg_4020':old,'donor_sha256':sha(donor),'first_seven_equal':sum(r['equal_shifted_bytes'] for r in rows[1:8]),'first_seven_total':7*3072,'verified_related':[]}
    for p in sorted(set(dd.glob('*.bin'))|{Path(q) for q in x.extra_donor}):
        b=p.read_bytes()
        if len(b)!=0x40000:continue
        for bank in (0,1):
            raw=b[bank*0x20000+0x1000:bank*0x20000+0xfffc];end=(len(raw.rstrip(b'\0'))+3)&~3
            if not end:continue
            c=transform(raw[:end]);
            if not verify_inner(c):continue
            # These are literal instruction-pattern candidates, not control flow or compatibility.
            result['verified_related'].append(dict(name=p.name,sha256=sha(b),bank=bank,length=len(c),reset_target=f'{int.from_bytes(c[1:3],"big"):04X}' if c[0]==2 else None,dp_literal_counts={f'{r:04X}':c[:-4].count(bytes([0x90,r>>8,r&255])) for r in (0xf0f4,0xf1f4,0xf2f4,0xf3f4,0xfc02,0xfc3d)}))
    (out/'vendor_summary.json').write_text(json.dumps(result,indent=2));print(json.dumps(result,indent=2))
if __name__=='__main__':main()
