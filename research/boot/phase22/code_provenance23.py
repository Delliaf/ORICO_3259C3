#!/usr/bin/env python3
"""W2 CODE-data provenance: original caller fragments; no device I/O or patch."""
import argparse,csv,hashlib,itertools,json,sys,zipfile
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
ZIP='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
ARCHIVE='1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998'
# End exclusive reservation ranges, NOT exact changed-byte sets.
HELPERS={'read':(0x59f7,0x5a10),'write':(0x5a10,0x5a32),'xcopy':(0xab00,0xab1c),'ccopy':(0xab1c,0xab39)}
CLASSIC={'F01':(0x20ad,0x20af),'F02':(0x20b7,0x20b9),'F07':(0x6a99,0x6a9c),'R1_page':(0x3e45,0x3e47)}
HYBRID={k:v for k,v in CLASSIC.items() if k!='R1_page'}|{'status':(0xa178,0xa1cd),'scan':(0xc685,0xc6ac),'ca3c':(0xca3c,0xca5e),'caa2':(0xcaa2,0xcac4),'f03_prefix':(0x308a,0x30d4),'f03_capacity':(0x30d4,0x3168)}
def sha(b):return hashlib.sha256(b).hexdigest()
def load(archive,baseline):
    assert sha(archive.read_bytes())==ARCHIVE and sha(baseline.read_bytes())==ZIP
    with zipfile.ZipFile(baseline) as z:
        raw,peer,header=[z.read(next(n for n in z.namelist() if n.endswith(s))) for s in ('orico_spi_1.bin','orico_spi_2.bin','orico_header.bin')]
    assert len(raw)==524288 and sha(raw)==BASE and raw==peer and raw[:len(header)]==header
    code=raw[0x10000:0x1df65];assert code==raw[0x30000:0x3df65]
    return code

def run(root,archive,baseline):
    code=load(archive,baseline);sys.path[:0]=[str(root/'phase2'),str(root/'phase10')]
    from audit import dec
    import vm_w1
    source=Path(vm_w1.__file__).read_bytes();assert sha(source)=='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'
    s=source.decode();anchor='elif op==0x93:self.a=self.code[(self.dp+self.a)&65535]';assert s.count(anchor)==1
    s=s.replace(anchor,'elif op==0x93:q=(self.dp+self.a)&65535;self.code_reads.append(q);self.a=self.code[q]')
    ns={};exec(compile(s,'<code-read-vm>','exec'),ns)
    class VM(ns['VM']):
        def __init__(self,*a,**kw):super().__init__(*a,**kw);self.code_reads=[]
    asm={int(x[:4],16):x[6:] for x in (root/'phase15/out/w2_LOCAL.asm').read_text().splitlines() if '.db ' not in x}
    for r in csv.DictReader((root/'phase16/out/w2_orphans.csv').open()):
        p,e=int(r['start'],16),int(r['end_exclusive'],16)
        while p<e:n,i,_=dec(code,p);assert p not in asm;asm[p]=i;p+=n
        assert p==e
    used=set()
    for p,i in sorted(asm.items()):
        n,t,_=dec(code,p);assert i==t and not used.intersection(range(p,p+n));used.update(range(p,p+n))
    assert len(asm)==29363
    def calls(t):
        direct={p for p,i in asm.items() if i in (f'LCALL 0x{t:04X}',f'LJMP 0x{t:04X}',f'ACALL 0x{t:04X}',f'AJMP 0x{t:04X}')}
        raw={p for p in range(len(code)-2) if code[p] in (2,18) and code[p+1:p+3]==t.to_bytes(2,'big')}
        assert direct==raw,(t,direct,raw);return direct
    copy_sites=calls(0xab1c);read_sites=calls(0x59f7);write_sites=calls(0x5a10)
    assert len(copy_sites)==16 and len(read_sites)==10 and len(write_sites)==3
    # Every AB1C direct caller, including actual alternate source/count branches.
    fixed=[(0x0448,0x0452,0x5878,0x2a,0x3600),(0x1f4f,0x1f59,0xbdca,8,0x3a04),(0x2131,0x213b,0x5cc4,7,0x3a05),(0x28e0,0x28ea,0xbdb2,7,0x3a00),(0x3b14,0x3b2c,0x5cae,10,0x3a10),(0x3b22,0x3b2c,0x5cb9,10,0x3a10),(0x83eb,0x83f5,0x001e,4,0x35f0),(0xdaec,0xdaf6,0x6c0c,200,0x7300)]
    rows=set();tested=set();counts={'copy_sessions':0,'generic_sessions':0,'conditional_unknown_sessions':0,'movc_reads':0,'negative_controls':0}
    def copy(entry,site,src,n,dst,bank,ea,*,x=None,d=None,bits=None,regs=None,view=code):
        v=VM(view,x=x,d={0xd0:bank<<3,0xa8:ea<<7,**(d or {})},bits=bits)
        for k,val in (regs or {}).items():v.setr(k,val)
        ret=v.run(entry,stop=None if site==0xdaf6 else site+3)
        assert ret==(('ret',0xab38) if site==0xdaf6 else ('stop',site+3))
        assert v.code_reads==list(range(src,src+n)) and v.writes==[(dst+i,code[src+i]) for i in range(n)]
        assert v.get(0x86)==0 and v.get(0xa8)==ea<<7
        return v
    for bank,ea,seed in itertools.product(range(4),range(2),(0x4100,0x41fd,0x7efe)):
        for entry,site,src,n,dst in fixed:
            v=copy(entry,site,src,n,dst,bank,ea);rows.add((site,src,src+n));tested.add(site);counts['copy_sessions']+=1;counts['movc_reads']+=len(v.code_reads)
        for mode in (0,1):
            src=0x580a if mode else 0x581c
            v=copy(0x006f,0x0082,src,18,0x3600,bank,ea,bits={0:mode});rows.add((0x0082,src,src+18));tested.add(0x0082);counts['copy_sessions']+=1;counts['movc_reads']+=18
        x={0x351e:seed>>8,0x351f:seed&255,0x3525:seed>>8,0x3526:seed&255}
        for k in range(3):
            src=0x5bdc+5*k;v=copy(0x2247,0x228e,src,5,seed+8,bank,ea,x=x,d={0x47:k,0x35:7},regs={4:seed>>8,5:seed&255});rows.add((0x228e,src,src+5));tested.add(0x228e);counts['copy_sessions']+=1;counts['movc_reads']+=5
        v=copy(0x23c6,0x23da,0xbdca,8,seed+28,bank,ea,x=x);rows.add((0x23da,0xbdca,0xbdd2));tested.add(0x23da);counts['copy_sessions']+=1;counts['movc_reads']+=8
        for k,site,n in ((0x40,0x69dd,2),(0x80,0x69f3,20),(0,0x6a06,20),(0xc0,0x6a1f,20),(1,0x6a38,20)):
            v=copy(0x69c0,site,0xc3ea,n,seed,bank,ea,x=x,regs={5:k});rows.add((site,0xc3ea,0xc3ea+n));tested.add(site);counts['copy_sessions']+=1;counts['movc_reads']+=n
        for k,n in ((0x40,2),(0x80,22)):
            v=copy(0x9d5e,0x9d85,0xc3d4,n,seed,bank,ea,x=x,regs={5:k});rows.add((0x9d85,0xc3d4,0xc3d4+n));tested.add(0x9d85);counts['copy_sessions']+=1;counts['movc_reads']+=n
    assert tested==copy_sites and len(rows)==21
    # Actual initialized generic reader: descriptor prefix and 56-byte loop.
    generic=set()
    for bank,ea in itertools.product(range(4),range(2)):
        for entry,src in ((0x0164,0x58a2),(0x02d6,0x58a6),(0x03cb,0x7dfb),(0x03d6,0x57e0),(0x03e9,0x58c8)):
            v=VM(code,d={0xd0:bank<<3,0xa8:ea<<7});assert v.run(entry,stop=0x03fb)==('stop',0x03fb)
            assert v.code_reads==[src] and v.a==code[src];generic.add((0x03f8,src,src+1));counts['generic_sessions']+=1;counts['movc_reads']+=1
        v=VM(code,x={0x3419:2},d={0xd0:bank<<3,0xa8:ea<<7});assert v.run(0x652e,stop=0x6567)==('stop',0x6567)
        assert v.code_reads==list(range(0x58cc,0x5904)) and v.writes==[(0x1040+i,code[0x58cc+i]) for i in range(56)]
        generic.add((0x654f,0x58cc,0x5904));counts['generic_sessions']+=1;counts['movc_reads']+=56
        # 03E1 does not initialize 39:3B. Demonstrate conditional stale pointer
        # exposure, NOT that host can create these states or reach these ranges.
        for src,_ in HELPERS.values():
            v=VM(code,d={0xd0:bank<<3,0xa8:ea<<7,0x39:255,0x3a:src>>8,0x3b:src&255})
            assert v.run(0x03e1,stop=0x03fb)==('stop',0x03fb) and v.code_reads==[src] and v.writes==[(0x35b4,255)]
            counts['conditional_unknown_sessions']+=1;counts['movc_reads']+=1
    # Four other dynamic pointer loops: local one-byte read with explicit kind
    # and pointer. Proves their dependency, not global allowed source ranges.
    for site,entry in ((0x40e0,0x40d2),(0x4126,0x4118),(0x417e,0x4170),(0x41eb,0x41dd)):
        for src,_ in HELPERS.values():
            v=VM(code,d={0x39:255,0x3a:src>>8,0x3b:src&255});assert v.run(entry,stop=site+3)==('stop',site+3) and v.code_reads==[src]
            counts['conditional_unknown_sessions']+=1;counts['movc_reads']+=1
    # Negative controls alter only transient model input, never write firmware.
    for addr in (0x0075,0x0081):
        mutant=bytearray(code);mutant[addr]^=1
        try:copy(0x006f,0x0082,0x580a,18,0x3600,0,1,bits={0:1},view=mutant)
        except AssertionError:counts['negative_controls']+=1
        else:raise AssertionError('escaped mutation')
    def record(t):
        site,a,b=t;return {'site':f'{site:04X}','start':f'{a:04X}','end_exclusive':f'{b:04X}','instruction_byte_overlap':len(used.intersection(range(a,b))),'reserved_overlap':{name:[k for k,(lo,hi) in spans.items() if max(a,lo)<min(b,hi)] for name,spans in [('helpers',HELPERS),('classic_R1',CLASSIC),('hybrid_EXP05',HYBRID)]}}
    assert used.intersection(range(0x58cc,0x5904))=={0x5901,0x5902,0x5903}
    # Four local immediate kind=1 readers: no CODE on these exact prefixes.
    xonly={0x89bc,0x89ea,0x8a0b,0xc246}
    for p in xonly:assert any(asm.get(q)=='MOV R3,#0x01' for q in range(p-12,p))
    unknown=read_sites-xonly-{0x654f};assert unknown=={0x03f8,0x40e0,0x4126,0x417e,0x41eb}
    triples=[]
    for p in sorted(asm):
        if code[p:p+2]==b'\x75\x39' and code[p+3:p+5]==b'\x75\x3a' and code[p+6:p+8]==b'\x75\x3b':triples.append([f'{p:04X}',f'{code[p+2]:02X}',f'{code[p+5]*256+code[p+8]:04X}'])
    return {'baseline_sha256':BASE,'validated_boundaries':len(asm),'copy_intervals':[record(t) for t in sorted(rows)],'initialized_generic_intervals':[record(t) for t in sorted(generic)],'conditional_unknown_generic_sites':[f'{p:04X}' for p in sorted(unknown)],'immediate_kind1_read_sites':[f'{p:04X}' for p in sorted(xonly)],'generic_write_sites':[f'{p:04X}' for p in sorted(write_sites)],'pointer_literal_triples':triples,**counts,'global_code_data_equivalence_proven':False,'scope':'conditional local caller execution, identical W2 CODE views; no physical USB, full producer provenance, IRQ, indirect alias or global reachability claim'}
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(n,type=Path) for n in ('root','archive','baseline','output')];a=p.parse_args();r=run(a.root,a.archive,a.baseline);a.output.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print({k:v for k,v in r.items() if isinstance(v,(int,bool))})
