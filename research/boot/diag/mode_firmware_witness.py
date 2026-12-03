"""Owner-local static verification of five already-tested standard mode pages.
No device I/O, arbitrary code execution, new vendor commands or firmware changes.
"""
import argparse
import hashlib
import json
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
SPANS={(0x0995,0x0c69):'930644b36d7065a88e0c7cc1dd6ffa138a7a75f782338785980747eda60ffa8b',
       (0x29bd,0x2b8d):'67b0dc0a3cee62b6f350e890639098ed8640f5e60359be55047242bc4bfe83e7',
       (0x69a8,0x6a76):'22c410412a2b5a9802ce7ecbfe1d81faf3e543e83d9949e2b88d4f5cc90254aa',
       (0x3dca,0x3f39):'6988e594ddb0bfcbf6f3debe32917d11cede144bf19bb5fded19729287b156e8',
       (0xb5b0,0xb5ea):'8b2dbb1502699ca3ffeb56159825c91e0035a71b306a77da572b2aa5254f2088',
       (0xc3ea,0xc3fe):'98cd7093db5485f51aa4ab7a3d83c5441abe6ec8267eb4f8305bceb6ab51064d'}
PAGES=(1,8,10,26,28)

def check(ok,msg):
    if not ok:raise ValueError(msg)

def select(code,page,alternate):
    # Model only the original additive page comparison chain. Stop before
    # any downstream gate or builder; never follow arbitrary firmware paths.
    check(page in PAGES and type(alternate) is bool,'only tested standard pages')
    pc=0x29d5 if alternate else 0x2a33;a=page
    ends={0x2a52:'cache_gate',0x2a69:'control_gate',0x29ea:'control_gate',
          0x2a7d:'power_builder',0x2b87:'local_reject'}
    for _ in range(24):
        if pc in ends:return ends[pc]
        op=code[pc]
        if op==0x24:a=(a+code[pc+1])&255;pc+=2
        elif op==0x14:a=(a-1)&255;pc+=1
        elif op in (0x60,0x70):
            take=(a==0) if op==0x60 else (a!=0)
            rel=int.from_bytes(code[pc+1:pc+2],'big',signed=True)
            pc+=2+(rel if take else 0)
        elif op==2:pc=int.from_bytes(code[pc+1:pc+3],'big')
        else:raise ValueError('unexpected instruction in selected chain')
    raise ValueError('bounded selector did not terminate')

def inspect(image):
    check(len(image)==524288 and hashlib.sha256(image).hexdigest()==BASE,'exact baseline required')
    expected={False:['local_reject','cache_gate','control_gate','power_builder','local_reject'],
              True:['local_reject','local_reject','control_gate','local_reject','local_reject']}
    for base in (0x10000,0x30000):
        code=image[base:base+65536]
        for (start,end),sha in SPANS.items():check(hashlib.sha256(code[start:end]).hexdigest()==sha,'reviewed routine span mismatch')
        for alt in (False,True):check([select(code,p,alt) for p in PAGES]==expected[alt],'page dispatch mismatch')
        check(int.from_bytes(code[0x3e17:0x3e1b],'big')==0xffffffff and int.from_bytes(code[0x3e30:0x3e34],'big')==18000,'power constants mismatch')
        check(code[0xc3ec]&4==0 and code[0xc3ec]&1==0,'cache template WCE/RCD mismatch')
        check(code[0x6a09:0x6a0f]==bytes.fromhex('904c75e07043') and code[0x6a22:0x6a28]==bytes.fromhex('904e04e0702a'),'cache read conditions mismatch')
        check(code[0x69e0:0x69e5]==bytes.fromhex('300f6f802a') and code[0x6a4f:0x6a52]==bytes.fromhex('4404f0'),'cache changeability or bit-setting mismatch')
        check(code[0x0a0e:0x0a20]==bytes.fromhex('e020e2047d0180027d00904c5bedf0300f03'),'cache parser staging mismatch')
    return {'baseline_sha256':BASE,'verified_spans_per_bank':len(SPANS),'banks':2,'selector_cases':20,
            'tested_pages':[f'{p:02X}' for p in PAGES],
            'normal_selection':expected[False],'alternate_selection':expected[True],
            'power_default_timer_raw':18000,'power_timer_changeable_mask':0xffffffff,
            'cache_template_wce':False,'cache_template_rcd':False,
            'cache_current_and_saved_sources_distinct':True,
            'cache_enable_report_inverts_nonzero_config_flag':True,
            'cache_changeable_path_conditional':True,
            'cache_setter_stages_inverted_flag_before_gate':True,
            'setter_commit_attested':False,
            'scope':'static bounded page selection only; downstream gates and hardware not executed',
            'physical_path_attested':False,'write_performed':False,'live_authorized':False}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('owner_local_baseline');a=p.parse_args()
    f=Path(a.owner_local_baseline);check(f.is_file() and f.stat().st_size==524288,'exact image size required')
    print(json.dumps(inspect(f.read_bytes()),indent=2,sort_keys=True))
