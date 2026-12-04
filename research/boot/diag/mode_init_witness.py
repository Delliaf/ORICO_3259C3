"""Owner-local witness for original MODE SENSE initialization.
Scoped to accepted DBD=1, normal direct cache/control branches. No hardware I/O.
"""
import argparse
import hashlib
import json
from pathlib import Path
from mode_read_semantics import BASE, CONTROLS, cache_slice, control_byte3, require

SPANS={
    (0x292f,0x2970):'bb463f662a8810f5e30f1f3f31a5dd36ddeb35f4f0c649d46839aa6104ec3d02',
    (0x2970,0x29bd):'fd0a7c7a628297ac00421a59183c371c0a62f64a54de6c3424938264a0110abe',
    (0x29bd,0x2a2d):'7e9206a6588e85ac248d74c6f145037d25d511d147db26b4fa8d7b17abca053f',
    (0x2a2d,0x2a7d):'09db5d58b62417619e3634eed815379cbdb5ea768951541950a1ba4b0908d748',
    (0xdc0d,0xdc19):'dbac4ba84d7526c4fa2adc75c80f3858f55710aa79869e3322f7b13aaad406c3',
    (0xaaec,0xaaf6):'3c56fdd9651d161db7ca7cc1e7fae265b7e9e5971a3314425255935c68db2048',
}


def zero_fill(code,seed):
    # Model the exact selected caller setup and helper loop: MOV R5,#FF,
    # CLR A, MOVX @DPTR,A, INC DPTR, DJNZ R5. No modeled hardware address.
    require(code[0x2967:0x2970]==bytes.fromhex('7e3a7f007dff12aaec'),'fill caller mismatch')
    require(code[0xaaec:0xaaf6]==bytes.fromhex('8e838f82e4f0a3ddfc22'),'fill helper mismatch')
    buf=bytearray([seed]*256);count=code[0x296c]
    require(count==255,'fill count mismatch')
    pos=0
    while count:
        buf[pos]=0;pos+=1;count-=1
    require(pos==255 and buf[-1]==seed,'fill extent mismatch')
    return buf


def inspect(image):
    require(isinstance(image,bytes) and len(image)==524288 and hashlib.sha256(image).hexdigest()==BASE,'exact original required')
    cases=0;fill_cases=0
    for offset in (0x10000,0x30000):
        code=image[offset:offset+65536]
        for (start,end),sha in SPANS.items():
            require(hashlib.sha256(code[start:end]).hexdigest()==sha,'reviewed initializer span mismatch')
        require(code[0x2947:0x2951]==bytes.fromhex('903521743af0a37404f0') and
                code[0x295d:0x2967]==bytes.fromhex('903521743af0a37408f0'), 'header layout mismatch')
        # The DBD branch skips the descriptor-building call when bit3 is set.
        require(bytes.fromhex('20e30e7e357f21122dbb') in code[0x2990:0x29b0], 'DBD branch mismatch')
        for seed in range(256):
            buf=zero_fill(code,seed);fill_cases+=1
            for width in (6,10):
                start=4 if width==6 else 8
                require(all(x==0 for x in buf[start:start+40]),'page not initialized')
                for gate in (False,True):
                    page,n=cache_slice(code,0x40,0,0,gate,buf[start])
                    require(n==2 and page[2]==(4 if gate else 0) and page[3:]==bytes(17),'initialized cache mask mismatch')
                    require(control_byte3(code,0x40,buf[start+3])==0,'initialized control mask mismatch')
                    cases+=1
    return {'baseline_sha256':BASE,'banks':2,'span_checks':12,'fill_cases':fill_cases,
            'combined_mask_cases':cases,'response_clear_bytes':255,'header_offsets':{'mode6':4,'mode10':8},
            'normal_DBD1_descriptor_builder_skipped':True,
            'scope':'accepted normal direct cache/control pages, sequential slice only',
            'caller_initialization_for_selected_path_proven':True,
            'changeable_cache_rcd_from_zero_initialized_slice':False,
            'all_callers_or_async_proven':False,'actual_hardware_state_attested':False,
            'write_performed':False,'live_authorized':False}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('owner_local_baseline');a=p.parse_args()
    f=Path(a.owner_local_baseline);require(f.is_file() and f.stat().st_size==524288,'exact image size required')
    print(json.dumps(inspect(f.read_bytes()),sort_keys=True,indent=2))
