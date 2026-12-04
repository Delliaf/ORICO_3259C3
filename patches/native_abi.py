#!/usr/bin/env python3
"""Analyze actual pinned SDCC mcs51 model-small *caller-side* HAL ABI assembly.

Read-only source-driven compiler witness: no HAL provider, ROM, CODE-bank
placement, physical XDATA status semantics, reentrancy, interrupt contract,
flash image or release. A compiler assembly witness is NOT silicon ABI proof.
"""
from collections import Counter
import hashlib
import re

# Independently repeated actual SDCC4.5.0 #15242 -c assembly fingerprints
# derived from exact pinned W01 source Git blobs (W08.53 two full builds).
# A fully rehashed JSON artifact cannot authorize unrecognized machine code.
ASM_SHA256={
    'jm_w2_b2ea_tail24.c':'f97acd411cc973283bb67f10231d7bded14ff8c756f06cd37c64dffd9195b8f7',
    'jm_w2_buffer_followup24.c':'d6d03697ecc36ccebbb76325086a4662b1d82667535f51824e70c15de299acbf',
    'jm_w2_d4b3_gate24.c':'f8d11b15dce4677c680ea6da6aebd4bc2a322a7be00503cf8514d5ee7d228047',
    'jm_w2_d4c7_effect24.c':'0b3be632cd95eb0763188c7d6ab6e820710d1b8e2d18967e8471f4f9b2122072',
    'jm_w2_data_prepare24.c':'666435da6c55a5c4d2264c439cba5685be0acfa69c19cc8994670c3fda3a0689',
    'jm_w2_foreground24.c':'54e46b7f45d909afb4609d71129ca150d89c33c5595609b8848b11df13754030',
    'jm_w2_ingress24.c':'8bc76118a8effea21577a474f33c31e4060c96beb26628a6b54f5993a1752870',
    'jm_w2_inquiry24.c':'16f160a1a67c2a4a8173fd914b101d6db409d4d684b87169710d8aab64447ca7',
    'jm_w2_irq_completion24.c':'235295f4e4dafaf7213d3f2f398d6484c783099c879745d06c69c86e82a40321',
    'jm_w2_long_submit24.c':'62bf910f4844735b56c7cb5991b04bbb59c02f41ef0b54d1918e50caaac0327b',
    'jm_w2_nested_descriptor24.c':'30ca4c30a6485832b4cc2dbfea656fc30dcc043adbdfe5f33a65aeab6b8c1511',
    'jm_w2_queue_admission24.c':'ae23ead393209dae4250b9bf79621344f98684528adff6b48228460f30769443',
    'jm_w2_short_control24.c':'00212628aad7c077958568566b8db892c3170e7bad85d7380a0e7bdb6467adc5',
    'jm_w2_status24.c':'858914f0111b82aae1130a21875ee5317b832fb0f05956d07ff55c36ac604d7c',
    'jm_w2_status_wait24.c':'05cb4db1003a18bf2bb6c7294f4d1f34ae47e67f4204895e93447476b7411281',
}

TARGETS=('_jm_cread','_jm_xread','_jm_xwrite')
ABI_SECOND='_jm_xwrite_PARM_2'
CALL=re.compile(r'\s*(lcall|ljmp)\s+(_jm_(?:cread|xread|xwrite))\s*')
PARM=re.compile(r'\s*mov\s+_jm_xwrite_PARM_2\s*,\s*[^;\n]+')
DPTR=re.compile(r'\bmov\s+dptr\s*,')
DPL=re.compile(r'\bmov\s+dpl\s*,')
DPH=re.compile(r'\bmov\s+dph\s*,')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def make(asm_by_source, source_rows, graph):
    """Report exact observed assembly only, never declare external HAL solved."""
    require(isinstance(asm_by_source, dict)
            and set(asm_by_source)==set(source_rows)==set(ASM_SHA256)
            and len(asm_by_source)==15
            and graph['native_source_object_count']==15
            and graph['unbound_hardware_api']==[
                '_jm_cread','_jm_xread','_jm_xwrite','_jm_xwrite_PARM_2'],
            'unexpected source ABI evidence scope')
    total=Counter()
    per_source={}
    for source in sorted(asm_by_source):
        raw=asm_by_source[source]
        require(isinstance(raw,bytes) and 128<=len(raw)<=262144,
                'invalid emitted assembly length: '+source)
        require(sha(raw)==ASM_SHA256[source],
                'emitted SDCC assembly differs from pinned exact compiler witness: '+source)
        data=raw.decode('ascii')
        require('\r' not in data and '.optsdcc -mmcs51 --model-small' in data,
                'unexpected pinned target ASM format: '+source)
        lines=data.splitlines()
        calls=Counter()
        prelude=0
        for i,line in enumerate(lines):
            match=CALL.fullmatch(line)
            if match is None:
                continue
            operation,symbol=match.groups()
            require(symbol in source_rows[source]['references'],
                    'assembly target call absent from actual REL imports: '+source)
            calls[operation+' '+symbol]+=1
            prev='|'.join(t.strip() for t in lines[max(0,i-24):i]
                          if t.strip() and not t.lstrip().startswith((';','.')))
            require(DPTR.search(prev) or (DPL.search(prev) and DPH.search(prev)),
                    'missing actual caller-side DPTR argument setup: '+source+':'+str(i+1))
            prelude+=1
        parm=sum(PARM.fullmatch(line) is not None for line in lines)
        write_calls=sum(n for k,n in calls.items() if k.endswith(' '+TARGETS[-1]))
        require(parm==write_calls, 'SDCC global second-parameter write/call drift: '+source)
        seen={symbol for symbol in TARGETS if any(
            key.endswith(' '+symbol) for key in calls)}
        imported={symbol for symbol in TARGETS if symbol in source_rows[source]['references']}
        require(seen==imported,
                'actual REL HAL import not present as direct LCALL/LJMP in ASM: '+source)
        require((ABI_SECOND in source_rows[source]['references'])==(write_calls>0),
                'SDCC global second-parameter import drift: '+source)
        require(prelude==sum(calls.values()),
                'HAL caller-side DPTR prelude evidence incomplete')
        total.update(calls)
        total['xwrite_param_mov_count']+=parm
        total['dptr_prelude_observed_count']+=prelude
        per_source[source]={
            'asm_sha256':sha(raw),'asm_bytes':len(raw),
            'rel_sha256':source_rows[source]['rel_sha256'],
            'direct_hal_call_and_tail_branch_counts':dict(sorted(calls.items())),
            'xwrite_param_mov_count':parm,
            'dptr_prelude_observed_count':prelude,
        }
    require(sum(v for k,v in total.items() if k.startswith(('lcall ','ljmp ')))>0,
            'no emitted native HAL callsites')
    count=sum(v for k,v in total.items() if k.startswith(('lcall ','ljmp ')))
    require(total['xwrite_param_mov_count']==sum(v for k,v in total.items()
            if k.endswith(' _jm_xwrite')),
            'inconsistent xwrite storage witness count')
    require(total['dptr_prelude_observed_count']==count,
            'not all HAL callsites expose actual DPTR prelude')
    require(total.get('ljmp _jm_cread',0)==0
            and total.get('ljmp _jm_xread',0)==0,
            'new unexpected read tail branch requires review')
    return {
        'schema':1,'kind':'native-target-compiler-caller-side-hal-abi-witness',
        'target':'mcs51','model':'small','compiler_version':'SDCC 4.5.0 #15242',
        'object_count':len(per_source),
        'emitted_hal_callsite_count':count,
        'hal_call_and_tail_branch_counts':{k:total[k] for k in sorted(total)
                                          if k.startswith(('lcall ','ljmp '))},
        'xwrite_second_param_storage_symbol':ABI_SECOND,
        'xwrite_second_param_mov_count':total['xwrite_param_mov_count'],
        'dptr_prelude_observed_count':total['dptr_prelude_observed_count'],
        'per_source':per_source,
        'caller_side_compiler_output_observed':True,
        'external_hal_provider_found':False,
        'hal_implementation_verified':False,
        'callee_side_abi_verified':False,
        'return_register_contract_proven':False,
        'irq_and_stack_reentrancy_proven':False,
        'physical_xdata_semantics_verified':False,
        'real_code_bank_placement_verified':False,
        'rom_abi_verified':False,
        'complete_native_image_built':False,
        'hardware_validated':False,'image_exported':False,
        'scope':('Only exact real SDCC-emitted caller assembly for pinned '
                 'W01 original-reference semantic C. The DPTR prelude and '
                 'global second parameter storage are observed not an '
                 'independent device/callee ABI, physical MMIO or register '
                 'lifetime proof. Counts are static assembly sites, not '
                 'executed calls, SCSI commands or trace coverage.'),
    }
