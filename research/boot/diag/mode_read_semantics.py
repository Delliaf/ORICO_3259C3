"""Owner-local bounded witness for standard caching/control page construction.
Only exact stock image; synthetic state, no transport, writes to hardware or patch.
The reviewed template copy helper is abstracted, not full CPU/IRQ execution.
"""
import argparse
import hashlib
import json
from pathlib import Path
BASE = '6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
CONTROLS = (0, 0x40, 0x80, 0xc0)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def cache_slice(code, pc_control, current, saved, bit_gate, seed):
    """Interpret only the reviewed cache read-builder slice, with a copy contract.
    Caller initializes a synthetic destination; no real memory addressing API.
    Stop before pointer advancement. R3/R4/R5/R6/R7 and A are local scalars.
    """
    require(pc_control in CONTROLS and 0 <= current <= 255 and 0 <= saved <= 255
            and type(bit_gate) is bool and 0 <= seed <= 255, 'invalid synthetic state')
    dest=0x2000
    page=bytearray([seed]*20)
    mem={0x3525:dest>>8,0x3526:dest&255,0x4c75:current,0x4e04:saved}
    r=[0]*8;r[5]=pc_control
    a=0;dptr=0;pc=0x69c0;copies=[];visited=[]
    for _ in range(80):
        if pc==0x6a52:
            require(len(copies)==1,'copy cardinality')
            return bytes(page),copies[0]
        require(0x69c0<=pc<0x6a52,'unexpected slice boundary')
        op=code[pc];visited.append(pc)
        if 0xe8<=op<=0xef:a=r[op&7];pc+=1
        elif 0xf8<=op<=0xff:r[op&7]=a;pc+=1
        elif 0x78<=op<=0x7f:r[op&7]=code[pc+1];pc+=2
        elif op==0x24:a=(a+code[pc+1])&255;pc+=2
        elif op==0x44:a|=code[pc+1];pc+=2
        elif op in (0x60,0x70,0x80):
            take=op==0x80 or (a==0 if op==0x60 else a!=0)
            pc+=2+(int.from_bytes(code[pc+1:pc+2],'big',signed=True) if take else 0)
        elif op==0x30:
            require(code[pc+1]==0x0f,'unexpected bit predicate')
            pc+=3+(int.from_bytes(code[pc+2:pc+3],'big',signed=True) if not bit_gate else 0)
        elif op==0x90:dptr=int.from_bytes(code[pc+1:pc+3],'big');pc+=3
        elif op==0xa3:dptr=(dptr+1)&65535;pc+=1
        elif op==0xe0:
            require(dptr in mem or dest<=dptr<dest+20,'unexpected synthetic read')
            a=mem[dptr] if dptr in mem else page[dptr-dest];pc+=1
        elif op==0xf0:
            require(dest<=dptr<dest+20,'unexpected synthetic write')
            page[dptr-dest]=a;pc+=1
        elif op==0xf5:
            require(code[pc+1]==0x82,'unexpected direct destination')
            dptr=(dptr&0xff00)|a;pc+=2
        elif 0x88<=op<=0x8f:
            require(code[pc+1]==0x83,'unexpected direct destination')
            dptr=(dptr&255)|(r[op&7]<<8);pc+=2
        elif op==0x12:
            require(code[pc+1:pc+3]==b'\xab\x1c' and (r[6]<<8|r[7])==0xc3ea and (r[4]<<8|r[5])==dest and r[3] in (2,20),'unexpected copy contract')
            page[:r[3]]=code[0xc3ea:0xc3ea+r[3]];copies.append(r[3]);pc+=3
        else:raise ValueError('unsupported instruction in reviewed cache slice')
    raise ValueError('slice step limit')


def control_byte3(code, control, seed):
    # Actual comparison/branch, stopping at common continuation. The header
    # and pointer advance are outside this selected effect.
    require(control in CONTROLS and 0<=seed<=255,'invalid control fixture')
    require(code[0xb5cb:0xb5dc]==bytes.fromhex('e924c0600c80008d828c83a3a3a37410f0'),'control branch changed')
    a=(control+code[0xb5cd])&255
    return seed if a==0 else code[0xb5da]


def inspect(image):
    require(isinstance(image,bytes) and len(image)==524288 and hashlib.sha256(image).hexdigest()==BASE,'exact original required')
    count=0;control_count=0;profiles=[]
    for offset in (0x10000,0x30000):
        code=image[offset:offset+65536]
        require(code[0xab1c:0xab39]==bytes.fromhex('a2afc2af8c838d828e858f847586000586e493a31586f0a3dbf592af22'),'template helper changed')
        template=code[0xc3ea:0xc3fe]
        require(template[:2]==b'\x88\x12' and template[2]&5==0,'cache template mismatch')
        # Cross all 256 current/saved flags independently, both predicates,
        # four page controls and two initial buffer patterns; then all seed
        # values for changeability. Expected result is independent branch oracle.
        cases=0
        for control in CONTROLS:
            for gate in (False,True):
                for flag in range(256):
                    for cur,saved in ((flag,0),(0,flag)):
                        for seed in (0,255):
                            page,n=cache_slice(code,control,cur,saved,gate,seed)
                            expected=bytearray([seed]*20)
                            expected[:(2 if control==0x40 else 20)]=template[:(2 if control==0x40 else 20)]
                            on={0:cur==0,0x40:gate,0x80:True,0xc0:saved==0}[control]
                            if on:expected[2]|=4
                            require(page==bytes(expected) and n==(2 if control==0x40 else 20),'cache slice differs from oracle')
                            cases+=1
        for gate in (False,True):
            for seed in range(256):
                page,n=cache_slice(code,0x40,0,0,gate,seed)
                require(n==2 and page[2]==(seed|4 if gate else seed) and page[3:]==bytes([seed]*17),'changeable buffer effect mismatch')
                cases+=1
        for control in CONTROLS:
            for seed in range(256):
                require(control_byte3(code,control,seed)==(seed if control==0x40 else 0x10),'control byte effect mismatch')
                control_count+=1
        profiles.append({'cache_cases':cases,'control_cases':4*256,'template_copy_counts':{'current':20,'changeable':2,'default':20,'saved':20}})
        count+=cases
    return {'baseline_sha256':BASE,'banks':2,'cache_cases':count,'control_cases':control_count,'per_bank':profiles,
            'changeable_cache_byte2':'initial byte OR 0x04 when gate set; otherwise initial byte',
            'changeable_other_body_bytes':'not overwritten by this slice',
            'control_changeable_byte3':'not overwritten by selected branch',
            'current_saved_cache_flag_inverted':True,'default_wce_set':True,
            'copy_helper':'reviewed static contract, abstracted execution',
            'caller_initialization_proven':False,'stale_actual_response_proven':False,
            'physical_cache_state_proven':False,'write_performed':False,'live_authorized':False}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('owner_local_baseline');a=p.parse_args()
    f=Path(a.owner_local_baseline);require(f.is_file() and f.stat().st_size==524288,'exact image size required')
    print(json.dumps(inspect(f.read_bytes()),sort_keys=True,indent=2))
