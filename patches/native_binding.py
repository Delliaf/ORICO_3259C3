#!/usr/bin/env python3
"""Exact external symbol/provider graph over actual W01 SDCC .rel objects.

No synthetic imports, inferred C ABI, target placement, hardware memory
semantics, complete firmware or validated image. Same pure reference model
is used by the real linker prep and the independent saved artifact verifier.
"""
from collections import Counter

HAL=('_jm_cread','_jm_xread','_jm_xwrite','_jm_xwrite_PARM_2')
RUNTIME={
    '__gptrget':('libsdcc.lib','_gptrget.rel'),
    '__gptrput':('libsdcc.lib','_gptrput.rel'),
    '__mulint':('libint.lib','_mulint.rel'),
    '__mulint_PARM_2':('libint.lib','_mulint.rel'),
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def make(rows, runtime):
    """rows is {source: {'defines':..., 'references':...}}.

    Runtime names identify pinned actual library members, not physically
    proven target runtime/ABI. A reference is a symbol-table reference
    *per source object*, never a machine instruction invocation count.
    """
    require(type(rows) is dict and len(rows) in (11,13,14,15),
            'unexpected source object graph count')
    require(type(runtime) is dict and set(runtime)==set(RUNTIME)
            and all(runtime[k]=={'library':v[0],'member':v[1]}
                    for k,v in RUNTIME.items()),
            'actual runtime-member symbol provenance differs')
    defs={}
    importers={}
    by_object={}
    for source in sorted(rows):
        row=rows[source]
        own=set(row['defines'])-{'.__.ABS.'}
        refs=set(row['references'])-{'.__.ABS.'}
        require(own and all(x.startswith('_jm_') for x in own),
                'unrecognized native target definition set')
        require(not any(x in defs for x in own),
                'conflicting native link definitions')
        for x in own:
            defs[x]=source
        for x in refs:
            importers.setdefault(x,[]).append(source)
        by_object[source]={'defines':sorted(own),
                           'references':sorted(refs)}
    edges=[]
    for symbol in sorted(importers):
        if symbol in defs:
            kind='native-defined'
            provider={'source':defs[symbol]}
        elif symbol in runtime:
            kind='pinned-sdcc-runtime'
            provider=runtime[symbol]
        elif symbol in HAL:
            kind='unbound-hardware-api'
            provider=None
        else:
            raise ValueError('unreviewed Native target linker import: '+symbol)
        edges.append({'symbol':symbol,'binding':kind,
                      'provider':provider,'importers':sorted(importers[symbol]),
                      'source_object_reference_count':len(importers[symbol])})
    counts=Counter(x['binding'] for x in edges)
    unresolved=sorted(x['symbol'] for x in edges if x['binding']=='unbound-hardware-api')
    require(tuple(unresolved)==tuple(sorted(HAL)),
            'hardware import contract narrowed/expanded unexpectedly')
    require(counts['pinned-sdcc-runtime']==len(RUNTIME)
            and counts['native-defined']>0,
            'Native object graph lost actual runtime/internal binding')
    return {
        'schema':1,'kind':'native-target-rel-symbol-binding-graph',
        'native_source_object_count':len(rows),
        'native_defined_symbol_count':len(defs),
        'cross_object_native_symbol_count':counts['native-defined'],
        'pinned_runtime_symbol_count':counts['pinned-sdcc-runtime'],
        'unbound_hal_symbol_count':counts['unbound-hardware-api'],
        'source_object_reference_edges':sum(x['source_object_reference_count']
                                            for x in edges),
        'defined_by_source':{k:defs[k] for k in sorted(defs)},
        'object_symbols':by_object,
        'imports':edges,
        'unbound_hardware_api':unresolved,
        'semantic_abi_verified':False,
        'hardware_memory_semantics_verified':False,
        'physical_code_placement_verified':False,
        'full_target_link_completed':False,
        'image_exported':False,
        'scope':('Exact original W01-derived semantic C compiler object symbol '
                 'table only; runtime member provenance is real, but this '
                 'does not prove C call ABI, CODE-as-data, ROM, SFR/MMIO, '
                 'physical W2 map, IRQ/stack lifecycle, full image or hardware.')
    }
