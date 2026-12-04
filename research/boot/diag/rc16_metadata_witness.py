"""Owner-local static RC16 response-layout witness, exact stock image only.
No device access, arbitrary instruction execution or firmware modification.
The independently tested W01 capacity contract supplies call-side assumptions.
"""
import argparse
import hashlib
import json
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
SPANS={(0x4ff6,0x5101):'6f1085cf9d9bb76ef1e42d38bd5dc3c2ca885354e6d0eb8f84a2f0d15ad68dd7',
       (0xaaec,0xaaf6):'3c56fdd9651d161db7ca7cc1e7fae265b7e9e5971a3314425255935c68db2048'}


def require(ok,message):
    if not ok: raise ValueError(message)


def selected_layout(code):
    for (a,b),digest in SPANS.items():
        require(hashlib.sha256(code[a:b]).hexdigest()==digest,'reviewed routine span mismatch')
    # Exact caller and zero-fill loop contract.
    require(code[0x4ff6:0x4fff]==bytes.fromhex('7e3a7f007d2012aaec') and
            code[0xaaec:0xaaf6]==bytes.fromhex('8e838f82e4f0a3ddfc22'),'clear contract mismatch')
    # The reviewed successful local body copies six capacity result bytes,
    # zeroes two size bytes, then stores block-size middle byte and zero low byte.
    for i in range(6):
        require(code[0x5066+8*i:0x506e+8*i]==bytes((0x90,0x70,0xc5-i,0xe0,0x90,0x3a,2+i,0xf0)),
                'capacity store shape mismatch')
    require(code[0x5096:0x509b]==bytes.fromhex('e4a3f0a3f0') and
            code[0x50b9:0x50c0]==bytes.fromhex('903a0af0e4a3f0'),'size store shape mismatch')
    # The remaining successful local tail sets/clamps transfer length.
    # Other called helper/interrupt effects are outside this static proof.
    require(code[0x50c0:0x50c8]==bytes.fromhex('90341cf0a37420f0') and
            code[0x50f8:0x50fc]==bytes.fromhex('75410422'),'length/status tail mismatch')
    return {'clear_bytes':32,'selected_post_clear_response_offsets':list(range(2,12)),
            'selected_reserved_or_metadata_tail_offsets':list(range(12,32)),
            'conditional_tail_zero':True,'lbpme':False,'lbprz':False,'physical_block_exponent':0}


def inspect(image):
    require(isinstance(image,bytes) and len(image)==524288 and hashlib.sha256(image).hexdigest()==BASE,'exact baseline required')
    a,b=(selected_layout(image[x:x+65536]) for x in (0x10000,0x30000))
    require(a==b,'bank mismatch')
    return {'schema':'orico.diag.stock_rc16_layout.v1','baseline_sha256':BASE,'banks':2,'span_checks':4,
            'selected_layout':a,'scope':'selected local successful RC16 body; reviewed clear and explicit response stores; helper and async effects excluded',
            'physical_geometry_proven':False,'actual_runtime_path_proven':False,'live_authorized':False}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('owner_local_baseline');a=p.parse_args()
    f=Path(a.owner_local_baseline);require(f.is_file() and f.stat().st_size==524288,'exact image size required')
    print(json.dumps(inspect(f.read_bytes()),sort_keys=True,indent=2))
