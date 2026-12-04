"""W08: bounded original/E2 comparison using pinned DIAG observations.
No device access, unknown RAM reads fail, no image export or physical proof.
"""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
import zipfile
import zlib

BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
ZIP='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
PHASE16='1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998'
VM_SHA='ccdee2a467c20ccfee994d16bf9de220640916eda3c1f564d47a0a2e7277d6f8'
E2='50ea61e565d2e8254dd19248fcd10e4d38a24051a568a2ca826529add0211ee3'
PINS={'USB_BENCH_RAM_SELECTED.json':'76fdd9ccd85f0c52f8dba9e7afce2d91bbb8c8d7','USB_BENCH_MMIO_021.json':'70d96b9b881823e01ad2404a2739203575f81baa'}
MANIFEST='48c8aece28d0d0adc36215d9d68e8240009ce70c'
FIELDS=((0,0x3fc),(0x400,0x7fc),(0x1000,0xfffc),(0x10000,0x1fff8),(0x400,0x1fffc))
def require(ok,msg):
    if not ok:raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def pinned(path,digest):
    b=path.read_bytes();require(hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==digest,'source pin '+path.name);return json.loads(b)
def load(path):
    require(sha(path.read_bytes())==ZIP,'original archive')
    with zipfile.ZipFile(path) as z:
        def read(name):
            n=[s for s in z.namelist() if s.rsplit('/',1)[-1]==name];require(len(n)==1,'ZIP member');return z.read(n[0])
        a=read('orico_spi_1.bin');require(len(a)==0x80000 and sha(a)==BASE and a==read('orico_spi_2.bin') and a[:512]==read('orico_header.bin'),'original identity');return a
def rev(v):return int(f'{v:032b}'[::-1],2)
def crc(b,footer):
    data=b''.join(b[i:i+4][::-1] for i in range(0,len(b),4))
    return rev(zlib.crc32(data,0xffffffff if footer else 0)^0xffffffff)^(0x9f364376 if footer else 0)
def verify_outer(raw):
    for p in (0,0x20000):
        for i,(a,b) in enumerate(FIELDS):require(crc(raw[p+a:p+b],i==4)==int.from_bytes(raw[p+b:p+b+4],'big'),'outer checksum')
        require(raw[p+0x208:p+0x20c]==raw[p+0x1fffc:p+0x20000],'mirror')
    require(raw[0x10000:0x1fffc]==raw[0x30000:0x3fffc],'W2 copies')
def pack(raw,m):
    verify_outer(raw);out=bytearray(raw)
    require(m['baseline_sha256']==BASE and m['mode']=='nas-classic' and m['status']=='experimental-not-approved','manifest policy')
    require([int(e['offset'],16) for e in m['edits']]==[0x20ad,0x20b7,0x6a99,0x3e45,0xabff],'E2 scope')
    for e in m['edits']:
        require(e['window']=='W2' and e['bank']=='both','bank policy')
        a=int(e['offset'],16);old=bytes.fromhex(e['expected']);new=bytes.fromhex(e['replacement'])
        require(len(old)==len(new)>0 and a+len(old)<=0xdf65,'extent')
        for p in (0x10000,0x30000):
            require(out[p+a:p+a+len(old)]==old,'old bytes');out[p+a:p+a+len(old)]=new
    for p in (0,0x20000):
        for i in (3,4):
            a,b=FIELDS[i];out[p+b:p+b+4]=crc(out[p+a:p+b],i==4).to_bytes(4,'big')
        out[p+0x208:p+0x20c]=out[p+0x1fffc:p+0x20000]
        out[p+0x3fc:p+0x400]=crc(out[p:p+0x3fc],False).to_bytes(4,'big')
        require(out[p+0x400:p+0x10000]==raw[p+0x400:p+0x10000],'W1/config')
    require(out[0x40000:]==raw[0x40000:] and sha(out)==E2,'E2 identity');verify_outer(out);return bytes(out)
class Strict(dict):
    def get(self,a,default=None):
        require(a in self,f'unobserved XDATA read {a:04x}');return self[a]
def fixture(r,m):
    require(r['capture']['atomic'] is False and r['capture']['reset_default'] is False and r['missing_is_unknown'] is True,'capture policy')
    require(m['atomic'] is False and m['reset_default'] is False and m['flash']['running_code_attestation'] is False and m['ram']['image_view']['w1_runtime_ram'] is False,'view policy')
    require(m['flash']['baseline_hash_match'] is True and all(m['source_hashes'][k]==BASE for k in ('flash_pass1','flash_pass2')),'Flash reference')
    x={}
    for a,h in r['selected_xdata_hex'].items():
        for i,b in enumerate(bytes.fromhex(h)):
            k=int(a,16)+i;require(k not in x,'overlap');x[k]=b
    cap=r['capacity'];n=cap['reported_blocks'];pattern=bytes.fromhex(cap['pattern_le64'])
    require(int.from_bytes(pattern,'little')==n and n*cap['logical_bytes']==cap['bytes'],'capacity units')
    for a in cap['exact_pattern_addresses']:
        for i,b in enumerate(pattern):
            k=int(a,16)+i;require(k not in x or x[k]==b,'capacity overlap');x[k]=b
    require([x[0x3fa9+i] for i in range(4)]==[1,0,0,0] and all(x[0x4c00+i]==0 for i in range(8)),'identity observation')
    require([x[0x4b16],x[0x4b17]]==[0,0] and r['sense_observation']['key']==5,'stale sense observation')
    return x,n

def evaluate(raw,phase16,diag,manifest):
    r,m=(pinned(diag/k,v) for k,v in PINS.items());x,n=fixture(r,m)
    e2=pack(raw,pinned(manifest,MANIFEST));require(sum(a!=b for a,b in zip(raw,e2))==90,'E2 diff')
    require(sha(phase16.read_bytes())==PHASE16,'Phase16 archive')
    with zipfile.ZipFile(phase16) as z:s=z.read('phase11/vm_reset.py')
    require(sha(s)==VM_SHA,'VM source');ns={};exec(compile(s,'pinned_vm_reset.py','exec'),ns);VM=ns['VM']
    def run(code,start,end,ram,d):
        v=VM(code,ram,d);v.x=Strict(v.x);require(v.run(start,end,limit=512)==('stop',end),'VM boundary');return v
    b1=parser=bad=high=zero=0;values={'stock':{},'e2':{}};mutants=[]
    for bank in (0x10000,0x30000):
        stock=raw[bank:bank+0xdf65];new=e2[bank:bank+0xdf65]
        for rb,lun,port,pre in itertools.product(range(4),range(4),range(4),(0,0xa5)):
            ram={k:x[k] for k in (*range(0x3fa9,0x3fad),*range(0x4c00,0x4c08))};ram.update({0x3a04:pre,0x3a05:0x5a})
            d={0x40:lun,0x43:port,0xd0:rb<<3,0x86:0,0x81:0x6f}
            for label,code in (('stock',stock),('e2',new)):
                v=run(code,0x20a1,0x20fa,ram,d);actual=v.x[0x3a04]*256+v.x[0x3a05]
                expected=(pre*256+1) if label=='stock' and lun==0 else 0
                require(actual==expected,'B1 output oracle')
                reads=[0x3fa9+lun] if label=='stock' and lun==0 else [0x3fa9+lun,0x4c00+2*(port if label=='e2' else lun),0x4c01+2*(port if label=='e2' else lun)]
                require(v.reads==reads,'B1 read provenance');key=f'{actual:04X}';values[label][key]=values[label].get(key,0)+1
            b1+=1
        for rb,lba,count in itertools.product(range(4),(0,n-2,n-1,n,n+1,(1<<48)+n-1),(0,1,2,32768,0xffffffff)):
            ram={0x3558+i:0xa5 for i in range(12)};ram.update({0x3a08+i:v for i,v in enumerate(lba.to_bytes(8,'big')+count.to_bytes(4,'big'))})
            # Observed capacity table bytes are present, not inferred for other slots.
            ram.update({k:x[k] for k in (*range(0x4cfe,0x4d04),*range(0x4d76,0x4d7c))})
            end=0x31d4 if not count else 0x3168;d={0xd0:rb<<3,0x86:0,0x81:0x6f}
            a=run(stock,0x308a,end,ram,d);b=run(new,0x308a,end,ram,d)
            require((a.x,a.d,a.c,a.stack,a.ret,a.reads,a.writes)==(b.x,b.d,b.c,b.stack,b.ret,b.reads,b.writes),'parser preservation')
            require(not any(k in a.reads for k in range(0x4cfe,0x4d04)) and not any(k in a.reads for k in range(0x4d76,0x4d7c)),'unexpected capacity read')
            if count:
                require(int.from_bytes(bytes(a.x[0x355e+i] for i in range(6)),'little')==lba&((1<<48)-1),'LBA truncation oracle')
                require(int.from_bytes(bytes(a.x[0x3558+i] for i in range(4)),'little')==count,'count oracle')
                bad+=lba>=n or count>n-lba;high+=lba>>48!=0
            else:zero+=1
            parser+=1
    return {'baseline_sha256':BASE,'e2_sha256':E2,'e2_changed_bytes':90,'outer_checksums':10,'w1_config_unchanged':True,'b1_pairs':b1,'b1_values':values,'parser_pairs':parser,'parser_nonzero_beyond_observed_count':bad,'parser_high_lba_truncations':high,'parser_zero_counts':zero,'capacity_table_consulted':False,'observed_block_count':n,'observed_logical_bytes':r['capacity']['logical_bytes'],'ram_snapshot_atomic':False,'actual_lun_port_mapping_proven':False,'running_code_attested':False,'scope':'bounded original/E2 VM fragments; selected observed bytes plus explicit synthetic indices and CDBs','hardware_validated':False,'release_approved':False,'image_exported':False}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('baseline',type=Path);p.add_argument('phase16',type=Path);p.add_argument('diag',type=Path);p.add_argument('e2_manifest',type=Path);a=p.parse_args()
    print(json.dumps(evaluate(load(a.baseline),a.phase16,a.diag,a.e2_manifest),sort_keys=True,indent=2))
