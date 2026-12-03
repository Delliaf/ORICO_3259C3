"""Owner-local static census of the already reviewed standby latch literal.
Not a general memory/register scanner; no transport or firmware changes.
Raw literal matches are not a complete writer census or a reachability proof.
"""
import argparse
import hashlib
import json
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
# Known timer/reconnect sites only; check exact selected instruction sequences.
SITES=((0x6aaf,'907e24e06003026b3704f0','timer_read_and_hold'),
       (0x6aec,'907e24e4f0','busy_expiry_release'),
       (0xbb43,'301a06907e247401f0','reconnect_conditional_hold'))


def require(ok,message):
    if not ok: raise ValueError(message)


def inspect(image):
    require(isinstance(image,bytes) and len(image)==524288 and hashlib.sha256(image).hexdigest()==BASE,'exact baseline required')
    results=[]
    for base in (0x10000,0x30000):
        code=image[base:base+65536]
        for start,hexcode,label in SITES:
            expected=bytes.fromhex(hexcode)
            require(code[start:start+len(expected)]==expected,label+' instruction mismatch')
        literal=bytes.fromhex('907e24')
        matches=[i for i in range(len(code)-2) if code[i:i+3]==literal]
        require(matches==[0x6aaf,0x6aec,0xbb46],'unexpected raw literal match')
        results.append({'known_literal_matches':len(matches),
                        'hold_paths':2,'release_paths':1,
                        'release_in_busy_expiry_branch':True,
                        'reconnect_conditional_hold':True,
                        'other_direct_literal_matches':0})
    require(results[0]==results[1],'logical view disagreement')
    return {'baseline_sha256':BASE,'banks':2,'selected_per_bank':results[0],
            'scope':'fixed literal matches in original W2 views, selected instruction anchors only',
            'complete_writer_census_proven':False,'indirect_writers_excluded':False,
            'hardware_clock_producer_identified':False,'actual_register_semantics_proven':False,
            'physical_effect_proven':False,'live_authorized':False}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('baseline',type=Path);a=p.parse_args()
    require(a.baseline.is_file() and a.baseline.stat().st_size==524288,'exact image size required')
    print(json.dumps(inspect(a.baseline.read_bytes()),sort_keys=True,indent=2))
