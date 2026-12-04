#!/usr/bin/env python3
"""Owner-local bounded original opcode tests. No image output or device access."""
import argparse, hashlib, itertools, json, pathlib, sys, zipfile
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
ZIP='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
PINS={'phase10/vm_w1.py':'814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e','research/tools/window1_codec.py':'5482e73649d72617a5b325b04437de5a9671ff2c097cc9f704b58d16d3ad4ccc'}
def run(backup,root):
    assert hashlib.sha256(backup.read_bytes()).hexdigest()==ZIP
    with zipfile.ZipFile(backup) as z:
        raw=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))]
    assert len(raw)==2 and raw[0]==raw[1] and hashlib.sha256(raw[0]).hexdigest()==BASE
    for p,h in PINS.items():assert hashlib.sha256((root/p).read_bytes()).hexdigest()==h
    for s in ('phase10','research/tools'):sys.path.insert(0,str(root/s))
    from vm_w1 import VM
    from window1_codec import transform, BANKS, verify_inner
    w1=[transform(raw[0][o:o+n]) for o,n in BANKS];assert all(map(verify_inner,w1))
    w2=[raw[0][o:o+0xdf65] for o in (0x10000,0x30000)];assert w2[0]==w2[1]
    counts={};contradictions=0;selector_writes={}
    def inc(k):counts[k]=counts.get(k,0)+1
    for code in w2:
        assert code[0xd04c:0xd04f]==bytes.fromhex('7402f0')
        trial=bytearray(code);trial[0xd04d]=0x82 # transient instruction test only; never packaged
        for rb,ctx,flag,site in itertools.product(range(4),range(2),(0,1,2,255),(0x6a09,0x6a22,0x6a3b)):
            mem={a:0xa5 for a in range(0x342c,0x343e)}
            mem.update({0x3513:ctx,0x7e2d:0,0x4c75:flag,0x4e04:flag,0x4e05:flag,0x3525:0x36,0x3526:0,0x3602:0x10})
            v=VM(code,mem,{0xd0:rb*8});t=VM(trial,mem,{0xd0:rb*8})
            for cpu,feature in ((v,2),(t,0x82)):
                assert cpu.run(0xd042)[0]=='ret'
                assert cpu.x[0x342e]==0xef and cpu.x[0x342f]==feature and cpu.x[0x7e2d]==5
                assert cpu.get(0x6c)==0xdd and cpu.get(0x6d)==0x9a
                assert all(cpu.x[a]==0 for a in range(0x342c,0x343e) if a not in (0x342e,0x342f))
                assert cpu.x[0x3513]==ctx
                assert cpu.run(site,stop=0x6a52)==('stop',0x6a52)
                assert cpu.x[0x3602]==(0x14 if flag==0 else 0x10)
                assert cpu.x[0x4c75]==cpu.x[0x4e04]==cpu.x[0x4e05]==flag
            assert {a for a in v.x if v.x[a]!=t.x[a]}=={0x342f}
            assert [a for a,val in v.writes]==[a for a,val in t.writes]
            contradictions+=int(flag==0);inc('cache_feature_and_wce_pairs')
        for rb,flag in itertools.product(range(4),range(256)):
            v=VM(code,{0x4c5b:flag,0x4c75:0xaa,0x4e04:0xbb,0x4e05:0xcc},{0xd0:rb*8})
            assert v.run(0x3a50,stop=0x3a58)==('stop',0x3a58) and v.x[0x4c75]==flag
            assert v.run(0x3a8b,stop=0x3a95)==('stop',0x3a95) and v.x[0x4e04]==v.x[0x4e05]==flag
            v.x[0x4c75]=0xaa
            assert v.run(0x8b4d,stop=0x8b55)==('stop',0x8b55) and v.x[0x4c75]==flag
            inc('cache_policy_copy_sequences')
    for rb,s in itertools.product(range(4),range(256)):
        v=VM(w1[1],{0xd24f:s},{0xd0:rb*8})
        assert v.run(0x0a9c,stop=0x0acd)==('stop',0x0acd)
        addr={0:0xfa03,1:0xfa08,2:0xfa09,3:0xfa11,4:0xfa09,5:0xfa08}.get(s)
        assert v.writes==([] if addr is None else [(addr,0x18)])
        if addr is not None:selector_writes[f'{addr:04X}']=selector_writes.get(f'{addr:04X}',0)+1
        inc('w1b1_selector_single_pad')
        v=VM(w1[1],{0xd24f:s},{0xd0:rb*8})
        assert v.run(0x0b04,stop=0x0b3e)==('stop',0x0b3e)
        want={1:[(0xfa08,0x18),(0xfa09,8),(0xfa11,8)],2:[(0xfa08,8),(0xfa09,0x18),(0xfa11,8)],3:[(0xfa08,8),(0xfa09,8),(0xfa11,0x18)],4:[(0xfa08,8),(0xfa09,0x18),(0xfa11,8)]}.get(s,[])
        assert v.writes==want,(s,v.writes,want);inc('w1b1_selector_three_pad')
        v=VM(w1[1],{0xd24f:s},{0xd0:rb*8})
        assert v.run(0x0b6e,stop=0x0b89)==('stop',0x0b89)
        assert v.writes=={2:[(0xfa09,0x18),(0xfa11,8)],3:[(0xfa09,8),(0xfa11,0x18)]}.get(s,[])
        inc('w1b1_selector_two_pad')
    for rb in range(4):
        for bank,start,end,want in ((0,0x86cc,0x86d2,9),(1,0x15f0,0x15f6,3)):
            v=VM(w1[bank],{}, {0xd0:rb*8});assert v.run(start,stop=end)==('stop',end) and v.writes==[(0xfb09,want)];inc('w1_fb09_bank_difference')
    return {'baseline_sha256':BASE,'cases':counts,'total_cases':sum(counts.values()),'cache_disable_trial_wce_still_enabled_pairs':contradictions,'w1b1_single_pad_write_counts':selector_writes,'scope':'bounded original opcode VM and one transient feature operand comparison; no physical semantics, accepted command, packed candidate or full scheduler','hardware_validated':False,'release_approved':False,'new_packed_candidates':0}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('backup',type=pathlib.Path);p.add_argument('root',type=pathlib.Path);a=p.parse_args();print(json.dumps(run(a.backup,a.root),indent=2,sort_keys=True))
