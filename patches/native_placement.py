#!/usr/bin/env python3
"""Necessary-condition CODE tail capacity audit for real Native W2 RELs.

This only disproves append-all while preserving the original 57,189-byte
logical W2 window in a single 64KiB CODE space. It cannot prove a
physically available tail, byte ownership, cross-bank routing, ROM ABI,
safe relocation, executable memory, or a functioning release image.
"""
import hashlib
import json
from pathlib import Path
import re

HERE=Path(__file__).resolve().parent
REFERENCE=HERE/'evidence/w2_ghidra_cfg_original_window.json'
REFERENCE_BLOB='cd800e7f3af2d1d038c1d950810c73908ae17606'
ORIGINAL_W2_CODE_SHA256='2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54'
ORIGINAL_WINDOW_LENGTH=57189
CODE_SPACE_LENGTH=65536
ALL_NATIVE_DECLARED_CSEG=9090
SOURCE_MODULE_COUNT=15


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def blob(data):
    return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()


def reference():
    raw=REFERENCE.read_bytes()
    require(blob(raw)==REFERENCE_BLOB,
            'independent GHIDRA source provenance Git blob mismatch')
    obj=json.loads(raw)
    require(obj['original_code_sha256']==ORIGINAL_W2_CODE_SHA256
            and obj['original_cfg_sha256']=='372f4f528955a3ae7cdea985d9bfdd18f0c04b91960293589680bef6765259b8'
            and '57189-byte CODE' in obj['scope']
            and obj['scope'].startswith('original W2 ')
            and obj['original_ghidra_classified_instruction_starts']==29363
            and obj['unique_original_movx_sites_reached']==5560,
            'GHIDRA bounded original W2 CODE provenance/scope changed')
    return {
        'source_repo_path':'tools/ghidra-jms56x/w2-cfg-dptr-original-results.json',
        'source_git_blob':REFERENCE_BLOB,
        'original_w2_code_sha256':ORIGINAL_W2_CODE_SHA256,
        'original_w2_logical_code_window_start':0,
        'original_w2_logical_code_window_end_inclusive':ORIGINAL_WINDOW_LENGTH-1,
        'original_w2_logical_code_window_bytes':ORIGINAL_WINDOW_LENGTH,
        'not_proven_complete_original_logical_archive':True,
        'bytes_above_window_proven_unused':False,
        'physical_bank_topology_verified':False,
    }


def audit(unlinked_objects, summed_cseg):
    """Independent audit of actual SDCC .rel area declarations.

    Input is a verified {source: {'code_area_bytes':...,...}} dictionary
    from the independent source artifact inspector, not a human-authored
    placement map. No target firmware is linked by this function.
    """
    provenance=reference()
    require(isinstance(unlinked_objects,dict)
            and len(unlinked_objects)==SOURCE_MODULE_COUNT
            and all(type(name) is str and
                    re.fullmatch(r'jm_w2_[a-z0-9_]+24\.c',name)
                    for name in unlinked_objects),
            'Native CODE placement object count/identity unqualified')
    code_by_source={}
    for name,row in sorted(unlinked_objects.items()):
        n=row['code_area_bytes']
        require(type(n) is int and n>=0 and n<=CODE_SPACE_LENGTH,
                'invalid actual SDCC CSEG area declaration')
        code_by_source[name]=n
    native=sum(code_by_source.values())
    require(native==summed_cseg==ALL_NATIVE_DECLARED_CSEG,
            'Native CSEG does not match actual pinned source area sum')
    tail=CODE_SPACE_LENGTH-ORIGINAL_WINDOW_LENGTH
    excess=native-tail
    require(excess>0 and excess==743,
            'append-preserve W2 CODE tail feasibility changed; review required')
    assert provenance['original_w2_logical_code_window_end_inclusive']==0xdf64
    return {
        'schema':1,'kind':'w08-native-append-only-w2-code-necessary-capacity-audit',
        'scenario':'one-logical-64kiB-CODE-space-intact-original-W2-0000-through-DF64-and-all-15-native-objects-after',
        'reference_provenance':provenance,
        'logical_code_capacity_bytes':CODE_SPACE_LENGTH,
        'original_preserved_logical_window_bytes':ORIGINAL_WINDOW_LENGTH,
        'optimistic_post_original_tail_upper_bound_bytes':tail,
        'original_bytes_beyond_df64_proven_unused':False,
        'original_image_complete_outside_window':False,
        'native_source_object_count':len(code_by_source),
        'native_unlinked_cseg_declared_bytes':native,
        'native_unlinked_cseg_by_source':code_by_source,
        'native_cseg_excess_over_maximum_tail_bytes':excess,
        'minimum_logical_code_bytes_that_cannot_fit_append_only':excess,
        'additional_runtime_hal_startup_code_budget_qualified':False,
        'target_code_bank_routing_known':False,
        'replacement_original_sections_qualified':False,
        'append_only_preserving_entire_original_window_fits':False,
        'some_other_physical_placement_proven':False,
        'physical_w2_code_map_verified':False,
        'standalone_target_link_qualified':False,
        'flashable_firmware_generated':False,
        'hardware_validated':False,'image_exported':False,
        'release_approved':False,
        'scope':('Only an impossible append-all-in-one-64KiB-logical-CODE '
                 'necessary capacity scenario. GHIDRA bounded original '
                 'window is 57189 bytes, not a proof of unused bytes above '
                 'DF64. The 9090 compiled Native CSEG declarations exclude '
                 'SDCC runtime, ROM, HAL, startup and all verified physical '
                 'placement. Relocation, replacement and multi-bank access '
                 'require separately reviewed original device evidence.')
    }
