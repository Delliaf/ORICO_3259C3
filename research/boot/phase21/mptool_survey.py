#!/usr/bin/env python3
"""Read-only MPTool and historical OMV script audit; no tools/scripts executed."""
import configparser,hashlib,io,json,re,subprocess,sys,tempfile,zipfile
from pathlib import Path
def sha(x):return hashlib.sha256(x).hexdigest()
def load(p,h):
    b=Path(p).read_bytes();assert sha(b)==h;z=zipfile.ZipFile(io.BytesIO(b));assert z.testzip() is None;return z
def pe(p):
    b=p.read_bytes()
    s=subprocess.check_output(['objdump','-p',str(p)],text=True)
    h=subprocess.check_output(['objdump','-h',str(p)],text=True)
    base=int(re.search(r'^ImageBase\s+([0-9a-f]+)',s,re.M)[1],16)
    ss=[(int(m[2],16),int(m[3],16),int(m[4],16)) for m in re.finditer(r'^\s*\d+\s+(\S+)\s+([0-9a-f]{8})\s+([0-9a-f]{8})\s+[0-9a-f]{8}\s+([0-9a-f]{8})',h,re.M)]
    start=s.index(']: FW,');end=s.index('018   Entry: ID:',start)
    out={}
    for m in re.finditer(r'Entry: name:.*?\]: ([^,]+),.*?Leaf: Addr: 0x([0-9a-f]+), Size: 0x([0-9a-f]+)',s[start:end],re.S):
        n,rva,nbytes=m.groups();va=base+int(rva,16);nbytes=int(nbytes,16)
        o=next(o+va-v for l,v,o in ss if v<=va and va+nbytes<=v+l)
        out[n]={'bytes':nbytes,'sha256':sha(b[o:o+nbytes])}
    return {'sha256':sha(b),'resources':out}
def main():
    z=load(sys.argv[1],'604fdddbcadfdf2fb610586a4368f555be6fcce69da09237716b05714e9d945e')
    member=next(n for n in z.namelist() if n.endswith('.exe'));b=z.read(member)
    assert sha(b)=='94854107e41e3565004274694fe4fc85ee6c85e3176885089d6c1ed514633774'
    ini=next(n for n in z.namelist() if n.endswith('.ini'));p=configparser.ConfigParser();p.read_string(z.read(ini).decode('ascii'))
    keys={'setting':['EEPROMOnly','MPPortReset','MPSafeRemove'],'JMEXECUTE':['EnEEPROMUpdate','EnFWUpdate','EnCloneProduct','EnPartition','EnFormat','EnRWTest'],'JMEEPROM':['TableType','MapToHDName','StrBFromHDSN','EnSNfromHDDSN','StandbyTimer','EnJMS561StandbyTime','VenderID','ProductID'],'JMEEPROMVERIFY':['ProductID']}
    selected={s:{k:p[s][k] for k in ks} for s,ks in keys.items()}
    with tempfile.TemporaryDirectory() as td:
        f=Path(td)/'mptool.exe';f.write_bytes(b);new=pe(f)
    old={'JMB329FW':'48c3da341018a3c569bfdaa088d268417e7a5dcf85f0b7a53c4592fa3e1d25a7','JMS561_ROM0_MFG':'6db505c8e5a0fda500a5df3c867ee1c53362e2109d14ef87a7d52d1f647217ab','JMS561_ROM1_MFG':'ff7d001c991b42fe5d99c9860b6009594703501b0c0974f013c96cf4e8345c1e','JMS562_ROM0_MFG':'9010f9b909e4fdecf97382a3a77c675f2353042e76c7fecc0d1262330555e0c9','JMS562_ROM1_MFG':'9611b8dfa9fcf984b8d54e27035c0ee8ad0df1f973b217ea27be1fea81eef44b','JMS563_ROM1_MFG':'b1c3b38b15aff91553d53f868f0410ee7d7802ac73535e88628968a8216678a4','JMS565_ROM1_MFG':'9c91e0e7f3185b0d592da5b72bcfa18c99b873b5d8f3dcc495a80140d5c47935'}
    # Old resource hashes from separately verified owner-local 1.16.14.1; optional fresh comparison.
    if len(sys.argv)>4:
        o=pe(Path(sys.argv[4]));assert o['sha256']=='1d48dc6081383e9567c0ec5f4e244e7ac0503e5d33105bec0e6e9aff0551294c'
        assert {k:v['sha256'] for k,v in o['resources'].items()}==old
    changes={k:('new' if k not in old else 'same' if v['sha256']==old[k] else 'changed') for k,v in new['resources'].items()}
    z2=load(sys.argv[2],'b4addcdf5bf3677a6294cf28033a89eb4315e2a806b2f0ad7378f57b880a5d03')
    script=z2.read('chOpSmartinfo.sh');assert sha(script)=='356f83c18521e9d52ebf887bfb2c99f0dd5d338051bfb1228aa5fbf38fc5a752'
    s=script.decode('ascii');assert '-l devstat -l sataphy' in s and 'scttemp' not in s and 'scterc' not in s and 'sed -i' in s
    out={'mptool':new,'old_resource_comparison':changes,'config_member':Path(ini).name,'config_keys':selected,'cloudshell2_ini_present':any(Path(n).name.lower()=='cloudshell2.ini' for n in z.namelist()),'omv':{'sha256':sha(script),'retained_logs':['devstat','sataphy'],'explicit_scttemp':False,'explicit_scterc':False,'executes_inplace_edits_if_run':True,'executed':False},'scope':'static only; resource names do not prove physical ROM contents, config names do not establish device NVRAM offsets'}
    Path(sys.argv[3]).write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps(out,sort_keys=True))
if __name__=='__main__':main()
