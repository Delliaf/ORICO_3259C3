"""Owner-local static witness for selected standard B0/B1/B2 builders.
Exact stock image only. No transport, firmware modification or live access.
"""
import argparse
import hashlib
import json
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
SPANS={(0x2064,0x208c):'72c9686fc1ea8d4d7410f55db192abfb98923081d4b802f9c1adc9e3850a4c8c',
       (0x20a1,0x20fa):'93ea37a532d840461f51e0d6a8a532c423e4f7aa4180ab3908b2301a74243048',
       (0x2115,0x212b):'4aac915bd7a9f682d78a2201a68057b7b28afb56459dfd2248072d86e6884778'}

def require(ok,message):
    if not ok: raise ValueError(message)

def literal_fields(code,start,stop):
    # Interpret only the selected straight-line literal response-field stores.
    # A local 64-byte zeroed page models the existing cleared-response contract.
    out=bytearray(64);a=ptr=None;writes=[];pc=start
    while pc<stop:
        op=code[pc]
        if op==0x90:ptr=int.from_bytes(code[pc+1:pc+3],'big')-0x3a00;pc+=3
        elif op==0x74:a=code[pc+1];pc+=2
        elif op==0xa3:ptr+=1;pc+=1
        elif op==0xf0:
            require(ptr is not None and 0<=ptr<64 and a is not None,'unexpected response store')
            out[ptr]=a;writes.append(ptr);pc+=1
        else:raise ValueError('unexpected instruction in literal slice')
    require(pc==stop,'slice boundary')
    return out,writes

def inspect(image):
    require(isinstance(image,bytes) and len(image)==524288 and hashlib.sha256(image).hexdigest()==BASE,'exact baseline required')
    results=[]
    for base in (0x10000,0x30000):
        c=image[base:base+65536]
        for (start,stop),digest in SPANS.items():
            require(hashlib.sha256(c[start:stop]).hexdigest()==digest,'selected span mismatch')
        # Same selected flag-address computation and read in the three builders.
        reads=[c[s:s+12] for s in (0x2064,0x20a1,0x2115)]
        require(reads[0]==reads[1]==reads[2],'distinct predicate sources')
        require(c[0x2070]==0x70 and c[0x2070+1]==3 and c[0x2072]==2,'B0 branch mismatch')
        require(c[0x20ad]==0x60 and c[0x20ad+1]==8 and c[0x2121]==0x60 and c[0x2121+1]==0x28,'B1/B2 branch mismatch')
        b0,w0=literal_fields(c,0x2075,0x2089)
        b1,w1=literal_fields(c,0x20af,0x20b5)
        b2,w2=literal_fields(c,0x2123,0x2129)
        require(w0==[22,23,27,31] and w1==[5] and w2==[5],'response field extent mismatch')
        result={'b0_max_unmap_lba_count':int.from_bytes(b0[20:24],'big'),
                'b0_max_unmap_descriptors':int.from_bytes(b0[24:28],'big'),
                'b0_optimal_unmap_granularity':int.from_bytes(b0[28:32],'big'),
                'b1_rotation':int.from_bytes(b1[4:6],'big'),'b2_lbpu':bool(b2[5]&128)}
        require(result=={'b0_max_unmap_lba_count':65472,'b0_max_unmap_descriptors':1,
                         'b0_optimal_unmap_granularity':1,'b1_rotation':1,'b2_lbpu':True},'literal field mismatch')
        results.append(result)
    require(results[0]==results[1],'bank mismatch')
    return {'baseline_sha256':BASE,'banks':2,'span_checks':6,'same_predicate_read':True,
            'nonzero_flag_selected_fields':results[0],
            'zero_flag':'B0/B2 skip these literal stores; single-device B1 follows rotation-table branch',
            'scope':'static selected literal-store effects, cleared response assumed; B1 single-device mode branch only',
            'actual_flag_owner_proven':False,'actual_trim_support_proven':False,
            'rc16_path_in_scope':False,'physical_effect_proven':False,'live_authorized':False}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('owner_local_baseline');a=p.parse_args()
    f=Path(a.owner_local_baseline);require(f.is_file() and f.stat().st_size==524288,'exact image size required')
    print(json.dumps(inspect(f.read_bytes()),sort_keys=True,indent=2))
