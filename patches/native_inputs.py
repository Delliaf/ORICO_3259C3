#!/usr/bin/env python3
"""Read-only exact Native compiler inputs plus opt-in actual linker diagnostic.

The SDCC linker runs to a deliberate HAL-unresolved state; no qualified
target layout, ROM/IRQ ABI, firmware packaging, deployment or export.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import source_artifacts as artifacts
import native_binding

native = artifacts.native
guard = artifacts.guard
require = artifacts.require
sha = artifacts.sha

# Known model-small runtime member provenance in the verified SDCC package.
# These are direct symbol providers only, never a qualified target link.
RUNTIME = {
    'libsdcc.lib': {
        '_gptrget.rel': ('__gptrget',),
        '_gptrput.rel': ('__gptrput',),
    },
    'libint.lib': {'_mulint.rel': ('__mulint', '__mulint_PARM_2')},
}


def read_group(directory, manifest_pin, source_set, prefix=''):
    root = Path(directory).absolute()
    require(root.is_dir() and root.resolve()==root, 'invalid/redirected input group')
    commit, sources, archive_name, hal, runtime = native.SOURCE_SETS[source_set]

    def read(name, limit, digest):
        data = native.read_regular(root/name, limit)
        require(type(digest) is str and re.fullmatch('[a-f0-9]{64}',digest)
                and sha(data)==digest, 'input digest mismatch: '+name)
        return data

    manifest_raw=read('w01_objects.json',65536,manifest_pin)
    m=json.loads(manifest_raw)
    require(manifest_raw==(json.dumps(m,sort_keys=True,indent=2)+'\n').encode(),
            'noncanonical native input manifest')
    kind=('w01-w2-target-relocatable-components' if source_set=='24lm'
          else 'w01-w2-target-relocatable-extension')
    require(m['schema']==1 and m['kind']==kind and m['w01_source_commit']==commit
            and m['source_git_blobs']=={native.SOURCE_PREFIX+n:d for n,d in sources.items()}
            and m['compiler_source_commit']==native.pinned.PIN
            and m['toolchain_package_sha256']==native.pinned.PACKAGES
            and m['target']=='mcs51' and m['model']=='small'
            and m['stack_auto'] is False
            and m['real_sdcc_compilation_per_source']==2
            and m['module_count']==len(sources) and set(m['objects'])==set(sources)
            and m['archive_name']==archive_name
            and m['required_unbound_hardware_api']==list(hal)
            and m['required_sdcc_runtime_symbols']==list(runtime)
            and all(m[k] is False for k in ('hal_and_rom_abi_binding_verified',
                'target_placement_verified','standalone_firmware_built','runtime_complete',
                'original_input_used','hardware_validated','release_approved','image_exported')),
            'input group identity or scope mismatch')
    if source_set in native.EXTENSION_PINS:
        require(m['source_set']==source_set and m['baseline_eight_modules_replaced'] is False
                and m['independent_w01_rel_sha256']==native.EXTENSION_PINS[source_set],
                'extension source provenance mismatch')
    archive=read(archive_name,native.MAX_LIB,m['archive_sha256'])
    require(len(archive)==m['archive_bytes'],'archive length mismatch')
    members={}
    rows={}
    for name,row in sorted(m['objects'].items()):
        member=Path(name).with_suffix('.rel').name
        raw=read(prefix+member,native.MAX_OBJECT,row['rel_sha256'])
        defs,refs=native.symbols(raw,name)
        require(row['source_blob']==sources[name] and row['rel_bytes']==len(raw)
                and row['defined_symbols']==sorted(defs)
                and row['referenced_symbols']==sorted(refs),
                'object provenance/symbol mismatch: '+name)
        if source_set in native.EXTENSION_PINS:
            require(sha(raw)==native.EXTENSION_PINS[source_set][name],
                    'extension independent object pin mismatch: '+name)
        areas=artifacts.relocatable_area_requirements(raw,overlay=(source_set in native.EXTENSION_PINS))
        rows[name]={'defines':sorted(defs),'references':sorted(refs),
                    'rel_sha256':sha(raw),'areas':areas}
        members[member]=raw
    require(list(members)==m['archive_members'],'member list mismatch')
    require(native.validate_symbol_contract(rows,hal,runtime)==m['unresolved_symbols'],
            'group symbol closure mismatch')
    # Component-only outputs must contain precisely the declared artifact set.
    # A full pipeline directory also includes unrelated historical profiles.
    if not prefix:
        require({f.name for f in root.iterdir()}=={'w01_objects.json',archive_name,*members},
                'unexpected component-directory contents')
    return {'manifest_sha256':manifest_pin,'source_set':source_set,
            'source_commit':commit,'archive_name':archive_name,
            'archive_sha256':sha(archive),'archive':archive,'members':members,
            'objects':rows,'unresolved_symbols':m['unresolved_symbols']}


def ar_read(sdar, archive, member, cwd):
    p=subprocess.run([str(sdar),'-p',str(archive),member],cwd=cwd,
                     capture_output=True,timeout=60)
    require(p.returncode==0 and not p.stderr and 0<len(p.stdout)<=native.MAX_OBJECT,
            'archive member read failed: '+member)
    return p.stdout


def list_members(sdar,archive,cwd):
    p=subprocess.run([str(sdar),'-t',str(archive)],cwd=cwd,
                     capture_output=True,text=True,timeout=60)
    require(p.returncode==0 and not p.stderr,'archive listing failed')
    members=p.stdout.splitlines()
    require(len(members)==len(set(members)),'duplicate archive member name')
    return members


def check_group_archive(group,sdar,stage):
    archive=stage/group['archive_name']
    archive.write_bytes(group['archive'])
    require(list_members(sdar,archive,stage)==list(group['members']),
            'actual archive member inventory mismatch')
    for member,raw in group['members'].items():
        require(ar_read(sdar,archive,member,stage)==raw,
                'actual archive member bytes mismatch: '+member)


def runtime_providers(toolroot,stage):
    sdar=toolroot/'bin/sdar'
    root=toolroot/'share/sdcc/lib/small'
    providers={}
    libraries={}
    for library,selected in RUNTIME.items():
        path=root/library
        raw=native.read_regular(path,native.MAX_LIB)
        available=list_members(sdar,path,stage)
        libraries[library]={'sha256':sha(raw),'selected_members':{}}
        for member,symbols in selected.items():
            require(available.count(member)==1,'runtime archive member missing: '+member)
            rel=ar_read(sdar,path,member,stage)
            definitions=set()
            references=set()
            for line in rel.decode('ascii').splitlines():
                m=re.fullmatch(r'S (\S+) (Def|Ref)[0-9A-Fa-f]+',line.strip())
                if m:
                    (definitions if m[2]=='Def' else references).add(m[1])
            require(set(symbols)<=definitions,'runtime member does not define required symbols')
            libraries[library]['selected_members'][member]={
                'sha256':sha(rel),'defines':sorted(definitions-{'.__.ABS.'}),
                'references':sorted(references)}
            for symbol in symbols:
                require(symbol not in providers,'duplicate runtime provider: '+symbol)
                providers[symbol]={'library':library,'member':member}
    require(set(providers)==set(native.EXPECTED_SDCC_RUNTIME),'runtime provider coverage mismatch')
    return {'model':'small','package_sha256':native.pinned.PACKAGES,
            'libraries':libraries,'direct_provider_symbols':providers,
            'final_runtime_binding_verified':False}



def probe_target_link(groups, toolroot, stage, runtime):
    """Run the real SDCC linker on verified REL inputs, without a HAL shim.

    This is deliberately a failing linker diagnostic; only a reviewed HAL,
    startup/ROM ABI and layout can make a Native firmware link admissible.
    All intermediate .ihx/.map files stay in the temporary directory.
    """
    work=stage/'provisional-native-link'
    work.mkdir()
    contents={}
    for group in groups:
        for member,data in group['members'].items():
            require(member not in contents, 'duplicate native object name')
            contents[member]=data
    sdar=toolroot/'bin/sdar'
    for library,selected in sorted(RUNTIME.items()):
        archive=toolroot/'share/sdcc/lib/small'/library
        for member in sorted(selected):
            require(member not in contents, 'runtime/native object collision')
            data=ar_read(sdar,archive,member,stage)
            require(sha(data)==runtime['libraries'][library]['selected_members'][member]['sha256'],
                    'runtime member drift during linking')
            contents[member]=data
    require(len(contents)==sum(len(g['members']) for g in groups)+3
            and len(contents) in (14,16,17,18), 'unexpected native linker input count')
    for member,data in sorted(contents.items()):
        (work/member).write_bytes(data)
    command=[str(toolroot/'bin/sdcc'),'-mmcs51','--model-small',
             '--nostdlib','-o','native.ihx',*sorted(contents)]
    environment={**os.environ,'SDCC_HOME':str(toolroot),'LC_ALL':'C'}
    run=subprocess.run(command,cwd=work,env=environment,
                       capture_output=True,text=True,timeout=120)
    diagnostics=run.stdout+'\n'+run.stderr
    # ASlink treats the missing optional .lst listings as an error. Neither
    # these listings nor a generated .ihx are fabricated or exported.
    undefined=re.findall(r"\?ASlink-Warning-Undefined Global '([^']+)' referenced by module '([^']+)'",
                         diagnostics)
    missing=re.findall(r'\?ASlink-Error-<cannot open> : "([^"]+\.lst)"',diagnostics)
    other=[line for line in diagnostics.splitlines()
           if line.strip() and not re.fullmatch(
               r"\?ASlink-Warning-Undefined Global '[^']+' referenced by module '[^']+'",line)
           and not re.fullmatch(r'\?ASlink-Error-<cannot open> : "[^"]+\.lst"',line)]
    require(run.returncode==1,'unexpected provisional linker exit code')
    require(set(s for s,_ in undefined)==set(native.EXPECTED_HAL),
            'provisional linker did not expose exactly the known HAL imports')
    require(set(missing)=={Path(n).with_suffix('.lst').name for n in contents},
            'provisional linker listing diagnostics changed')
    require(not other,'additional linker diagnostics: '+repr(other[:5]))
    raw=native.read_regular(work/'native.map',256*1024)
    lines=raw.decode('ascii').splitlines()
    providers={}
    for sym,row in sorted(runtime['direct_provider_symbols'].items()):
        module=Path(row['member']).stem
        matches=[line for line in lines if re.search(
            r'\b'+re.escape(sym)+r'\s+'+re.escape(module)+r'\s*$',line)]
        require(len(matches)==1,'runtime symbol not uniquely bound by linker: '+sym)
        providers[sym]={'library':row['library'],'member':row['member'],
                        'map_definition_seen':True}
    return {'kind':'native-target-link-probe','actual_sdcc_link_executed':True,
            'link_exit_code':run.returncode,'link_completed':False,
            'qualified_target_layout':False,'qualified_hal_binding':False,
            'intermediate_images_retained':False,'firmware_image_exported':False,
            'runtime_definitions_resolved_by_linker':providers,
            'unresolved_hardware_symbols':sorted({s for s,_ in undefined}),
            'unresolved_hardware_reference_count':len(undefined),
            'listing_files_absent':len(missing),
            'provisional_map_sha256':sha(raw),
            'scope':'Temporary default linker layout only; no physical W2 map, ROM ABI, startup, stack, IRQ, complete image, physical or release qualification'}


def prepare(base,base_pin,extension,extension_pin,package_cache,base_layout='components',probe_link=False,qr_extension=None,qr_pin=None,short_extension=None,short_pin=None,v_extension=None,v_pin=None):
    guard.owner_local()
    require((qr_extension is None)==(qr_pin is None),
            'QR extension path and pinned manifest must be provided together')
    require((short_extension is None)==(short_pin is None),
            '24T extension path and pinned manifest must be provided together')
    require(short_extension is None or qr_extension is not None,
            '24T requires the independently pinned preceding 24QR source set')
    require((v_extension is None)==(v_pin is None),
            '24V extension path and pinned manifest must be provided together')
    require(v_extension is None or short_extension is not None,
            '24V requires the independently pinned preceding 24T source set')
    require(base_layout in ('components','pipeline'),'unknown baseline layout')
    groups=[read_group(base,base_pin,'24lm','w01_' if base_layout=='pipeline' else ''),
            read_group(extension,extension_pin,'24nop')]
    if qr_extension is not None:
        groups.append(read_group(qr_extension,qr_pin,'24qr'))
    if short_extension is not None:
        groups.append(read_group(short_extension,short_pin,'24t'))
    if v_extension is not None:
        groups.append(read_group(v_extension,v_pin,'24v'))
    rows={}
    for group in groups:
        for name,row in group['objects'].items():
            require(name not in rows,'duplicate source module')
            rows[name]=row
    unresolved=native.validate_symbol_contract(rows)
    with tempfile.TemporaryDirectory(prefix='w08-native-inputs-') as name:
        stage=Path(name)
        toolroot=native.pinned.restore_toolchain(stage,package_cache.resolve(strict=True))
        for group in groups:
            check_group_archive(group,toolroot/'bin/sdar',stage)
        runtime=runtime_providers(toolroot,stage)
        graph=native_binding.make(rows,runtime['direct_provider_symbols'])
        link_evidence=probe_target_link(groups,toolroot,stage,runtime) if probe_link else None
    a=[row['areas'] for row in rows.values()]
    result={'schema':1,'kind':'native-prelink-input-inventory',
            'groups':[{k:v for k,v in g.items() if k not in ('archive','members')}
                      for g in groups],
            'source_module_count':len(rows),
            'named_definitions':len({s for row in rows.values() for s in row['defines'] if s!='.__.ABS.'}),
            'all_archive_member_bytes_verified':True,
            'unlinked_area_declarations':{
              'code_bytes_sum':sum(x['code_area_bytes'] for x in a),
              'direct_data_bytes_sum':sum(x['direct_data_area_bytes'] for x in a),
              'bit_area_bits_sum':sum(x['bit_area_bits'] for x in a),
              'overlay_bytes_sum':sum(x.get('overlay_area_declared_bytes',0) for x in a),
              'register_bank_area_per_object_bytes':sorted(set(x['register_bank_0_area_bytes'] for x in a)),
              'scope':'unlinked declarations only; no overlay/reentrancy, address, stack or final footprint proof'},
            'unresolved_before_link':unresolved,
            'binding_graph':graph,
            'unbound_hal_symbols':list(native.EXPECTED_HAL),
            'runtime_provider_evidence':runtime,
            'original_input_used':False,'target_link_attempted':bool(probe_link),
            'target_placement_verified':False,'hal_binding_verified':False,
            'full_target_firmware_built':False,'full_G2_qualification':False,
            'hardware_validated':False,'image_exported':False,'release_approved':False}
    if link_evidence is not None:
        result['provisional_link_diagnostic']=link_evidence
    return result


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--base-dir',type=Path,required=True)
    p.add_argument('--base-sha256',required=True)
    p.add_argument('--base-layout',choices=['components','pipeline'],default='components')
    p.add_argument('--extension-dir',type=Path,required=True)
    p.add_argument('--extension-sha256',required=True)
    p.add_argument('--package-cache',type=Path,required=True)
    p.add_argument('--probe-link',action='store_true',help='real SDCC diagnostic linker run, no output image')
    p.add_argument('--qr-extension-dir',type=Path,help='optional two-module Phase24QR source/REL extension')
    p.add_argument('--qr-extension-sha256',help='exact Phase24QR extension manifest checksum')
    p.add_argument('--short-extension-dir',type=Path,help='optional Phase24T short primary command source/REL extension')
    p.add_argument('--short-extension-sha256',help='exact Phase24T extension manifest checksum')
    p.add_argument('--v-extension-dir',type=Path,help='optional Phase24V B2EA source/REL extension')
    p.add_argument('--v-extension-sha256',help='exact Phase24V extension manifest checksum')
    a=p.parse_args(argv)
    try:
        r=prepare(a.base_dir,a.base_sha256,a.extension_dir,a.extension_sha256,
                  a.package_cache,a.base_layout,a.probe_link,a.qr_extension_dir,a.qr_extension_sha256,
                  a.short_extension_dir,a.short_extension_sha256,
                  a.v_extension_dir,a.v_extension_sha256)
        print(json.dumps(r,sort_keys=True,indent=2))
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RuntimeError,subprocess.SubprocessError) as e:
        print('FAIL: '+str(e),file=sys.stderr)
        return 1
    return 0


if __name__=='__main__':
    sys.exit(main())
