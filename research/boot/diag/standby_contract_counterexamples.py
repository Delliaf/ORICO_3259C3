"""Minimal offline discriminators for incorrect stock timer assumptions.
Reuses the reviewed fixed timer witness. No hardware I/O or image generation.
"""
import argparse
import hashlib
import json
from pathlib import Path
from standby_sequence_witness import BASE, MASK, Timer, require
from standby_transition_contract import expected

# count, limit, permitted, armed, connected, held, busy
# Each alternative outcome expresses one intentionally incorrect model.
CASES = (
    ('zero_means_disabled', (0,0,True,True,True,0,False), ('common_tail',0,0)),
    ('max_means_infinite', (MASK-1,MASK,True,True,True,0,False), ('common_tail',MASK,1)),
    ('only_one_means_held', (5999,6000,True,True,True,2,False), ('expiry_boundary',6000,1)),
    ('busy_always_pauses', (5998,6000,True,True,True,0,True), ('common_tail',5998,0)),
    ('busy_expiry_consumes_tick', (5999,6000,True,True,True,0,True), ('common_tail',6000,1)),
    ('signed_comparison', (0x7ffffffe,0x80000000,True,True,True,0,False), ('expiry_boundary',0x7fffffff,1)),
    ('saturating_increment', (MASK,1,True,True,True,0,False), ('expiry_boundary',MASK,1)),
)


def inspect(image):
    require(isinstance(image,bytes) and len(image)==524288 and hashlib.sha256(image).hexdigest()==BASE,'exact baseline required')
    results=[]
    for base in (0x10000,0x30000):
        code=image[base:base+65536]
        rows=[]
        for name,state,incorrect in CASES:
            count,limit,enable,armed,link,held,busy=state
            t=Timer(code,limit,count=count,enable=enable,armed=armed,link=link,latch=held,busy=busy)
            actual=(t.tick(),t.count,t.x[0x7e24])
            require(actual==expected(*state),'reviewed contract mismatch')
            require(actual!=incorrect,'incorrect alternative not distinguished')
            rows.append({'incorrect_assumption':name,'observed':actual,
                         'incorrect_prediction':incorrect,'distinguished':True})
        results.append(rows)
    require(results[0]==results[1],'logical views disagree')
    return {'baseline_sha256':BASE,'views':2,'discriminators_per_view':results[0],
            'scope':'minimal synthetic observations, original timer prefix only',
            'independent_engine':False,'actual_setting_mapping_proven':False,
            'physical_effect_proven':False,'live_authorized':False}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('baseline',type=Path);a=p.parse_args()
    require(a.baseline.is_file() and a.baseline.stat().st_size==524288,'exact image size required')
    print(json.dumps(inspect(a.baseline.read_bytes()),sort_keys=True,indent=2))
