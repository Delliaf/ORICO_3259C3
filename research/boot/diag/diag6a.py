#!/usr/bin/env python3
"""Offline: distinguish UART output, USB interface descriptors and register service."""
import argparse, hashlib, itertools, json, re, subprocess, sys, tempfile, zipfile
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
def sha(b): return hashlib.sha256(b).hexdigest()
def run(root,backup,mp,diag):
    for sub in ('phase2','phase10','research/tools'): sys.path.insert(0,str(root/sub))
    sys.path.insert(0,str(diag))
    assert sha((diag/'diag_uart.py').read_bytes())=='97a69e66fb49014dfbc12923d6b89f7c5341ab2b12923a7605ea386a9e35e272'
    from diag_uart import Serial,VM
    from audit import load
    from window1_codec import transform,verify_inner
    assert sha(backup.read_bytes())=='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
    raw=load(backup); assert len(raw)==524288 and sha(raw)==BASE
    codes=[]
    for base in (0,0x20000):
        enc=raw[base+0x1000:base+0xfffc]; enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]; d=transform(enc); assert verify_inner(d) and transform(d)==enc; codes.append(d[:-4])
    w=raw[0x10000:0x1df65]; assert w==raw[0x30000:0x3df65]
    interfaces={}
    for p in (0x5712,0x7d8f,0x578b,0x7dbb,0x7ddb):
        n=int.from_bytes(w[p+2:p+4],'little'); assert w[p:p+2]==b'\x09\x02'; q=p; items=[]
        while q<p+n:
            l,t=w[q:q+2]; assert l>=2 and q+l<=p+n
            if t==4:
                assert l==9; items.append(list(w[q+2:q+8]))
            q+=l
        assert q==p+n and items and len({x[0] for x in items})==w[p+4]==1
        assert all(x[3:5]==[8,6] and x[5] in (0x50,0x62) for x in items)
        interfaces[f'{p:04X}']=items
    counts={'w1_tx':0,'w2_tx':0,'synthetic_register_read':0}
    for i,entry,gate in ((0,0xa952,0xe7e4),(1,0x262d,0xd265)):
        for b,flag,ea in itertools.product(range(256),(0,1),(0,128)):
            x={gate:flag,0x99:b^255}; v=Serial(codes[i],x=x,d={7:b,0xa8:ea},delay=1)
            assert v.run(entry)[0]=='ret' and v.tx==([] if flag else [b])
            assert v.x==x and v.writes==[] and v.reads==[gate] and v.get(0xa8)==ea; counts['w1_tx']+=1
    for entry,b,ea in itertools.product((0xdcd9,0xdce4,0xdcef),range(256),(0,128)):
        x={0x99:b^255}; v=Serial(w,x=x,d={7:b,0xa8:ea},pre_ready=True)
        assert v.run(entry)[0]=='ret' and v.tx==[b] and v.x==x and v.writes==v.reads==[]; counts['w2_tx']+=1
    # No hardware mapping assumed. Direct SFR and synthetic XDATA with same low address deliberately differ.
    for base,addr,b in itertools.product((0xd200,0xd400),(0x0098,0x0099,0xc098,0xc099),range(256)):
        x={base+11:255,base+12:0,base+13:0,base+14:addr&255,base+15:addr>>8,addr:b}
        v=Serial(codes[0],x=x,d={0x1a:base>>8,0x1b:0,0x99:b^255})
        assert v.run(0x9d91,stop=0x8272)==('stop',0x8272)
        assert v.writes==[(base+13,b),(base+11,0)] and v.x[addr]==b and v.get(0x99)==b^255 and not v.tx and addr in v.reads
        counts['synthetic_register_read']+=1
    assert sha(mp.read_bytes())=='50428e2cee33d85631c396e195954e18915a13be0028ad37327eaa78907a9bea'
    with zipfile.ZipFile(mp) as z, tempfile.TemporaryDirectory() as td:
        assert z.testzip() is None; b=z.read('JMFWUpdateDll.dll'); assert sha(b)=='1d63cc6b5495799f19e579b69f690df4864258fda38e6bc1c73ddbe5fe6daccc'
        p=Path(td)/'vendor.dll'; p.write_bytes(b)
        pe=subprocess.check_output(['objdump','-p',str(p)],text=True)
        assert re.search(r'\+base\[\s*78\].*JM_GetRegister',pe) and '00003ec0 Export RVA' in pe
        for rva,name in [('00035014','DeviceIoControl'),('00035028','CreateFileA'),('0003502c','GetLastError')]: assert re.search(rva+r'.*'+name,pe)
        def dis(a,b): return subprocess.check_output(['objdump','-d','-Mintel',f'--start-address={a:#x}',f'--stop-address={b:#x}',str(p)],text=True)
        assert '0x1001ea00' in dis(0x10003ec0,0x10003ec5) and '0x1001ded0' in dis(0x1001e050,0x1001e055)
        s=dis(0x1001ea00,0x1001eaa4)
        for a,k in [('1001ea78','0xdf'),('1001ea7d','0x10'),('1001ea86','0xfd'),('1001ea8b','0x1001e050')]: assert re.search(a+r':[^\n]*'+k,s)
        s=dis(0x1001ded0,0x1001e050)
        for a,k in [('1001dee8','0x10035028'),('1001df16','0x2c'),('1001dfac','0x20'),('1001dfa7','0x4d014'),('1001dfba','0x10035014'),('1001dfc2','0x1003502c')]: assert re.search(a+r':[^\n]*'+k,s)
    return {'baseline_sha256':BASE,'interfaces':interfaces,'cases':counts,'total':sum(counts.values()),'dll':{'export':'JM_GetRegister','ordinal':78,'body':'1001EA00','transport':'Windows SCSI_PASS_THROUGH_DIRECT','ioctl':'0004D014','vendor_family':'DF/10','device_handler':'unconfirmed'},'scope':'offline descriptor parsing, original CPU fragments, synthetic separate address spaces, static x86 disassembly; no live IO'}
if __name__=='__main__':
    p=argparse.ArgumentParser(); [p.add_argument(n,type=Path) for n in ('root','backup','mp','diag','output')]; a=p.parse_args(); r=run(a.root,a.backup,a.mp,a.diag); a.output.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print('DIAG6A_PASS',r['cases'],r['total'])
