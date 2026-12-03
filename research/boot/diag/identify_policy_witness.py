"""Owner-local static verification of the known standard media projection.
Exact stock inputs only, no I/O with hardware or firmware output.
"""
import argparse
import hashlib
import json
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
SPAN_SHA='db5bce6a42873e1e1d5931ad6103f7466613ee14059898e83e6421349ec6f902'

def check(ok,msg):
    if not ok: raise ValueError(msg)

def inspect(image):
    check(isinstance(image,bytes) and len(image)==524288 and hashlib.sha256(image).hexdigest()==BASE,'exact baseline required')
    for base in (0x10000,0x30000):
        code=image[base:base+65536]
        # Review only the final standard metadata projection in the existing
        # W01 geometry routine. Full span digest pins branch and store details.
        check(hashlib.sha256(code[0x1b7c:0x1baf]).hexdigest()==SPAN_SHA,'reviewed projection span changed')
        check(code[0x1b7d:0x1b81]==bytes.fromhex('e547b40e'),'mode branch mismatch')
        check(code[0x1b82:0x1b90]==bytes.fromhex('903752e030e0047f0180027f0090'),'metadata bit branch mismatch')
    return {'baseline_sha256':BASE,'bank_spans_verified':2,
            'projection_input':'staged ATA IDENTIFY word169 bit0',
            'mode0e_projection':'boolean of bit0',
            'other_mode_projection':'zero',
            'word217_consulted_by_selected_projection':False,
            'scope':'static original selected geometry tail, W01 source semantics corroborated',
            'fresh_input_attested':False,'runtime_owner_attested':False,
            'actual_trim_support_proven':False,'live_authorized':False}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('owner_local_baseline');a=p.parse_args()
    f=Path(a.owner_local_baseline);check(f.is_file() and f.stat().st_size==524288,'exact image size required')
    print(json.dumps(inspect(f.read_bytes()),sort_keys=True,indent=2))
