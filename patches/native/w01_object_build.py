#!/usr/bin/env python3
"""Build exact W01 W2 semantic sources into real relocatable SDCC objects.

This is a compiler/linker input stage. No firmware placement, HAL binding,
real bus wiring, hardware access, or modified image output is implied.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import ci_compile as pinned

W01_COMMIT='dcf78236961cbf23ae5e1b35f211e98ca766fcb3'
SOURCES={
 'jm_w2_ingress24.c':'5cfa839835f9964ab95861321794587c60e2a96a',
 'jm_w2_inquiry24.c':'d2a41800e9f2d35205c09471d22f3f1dbbf9fb6b',
 'jm_w2_foreground24.c':'09b62c06a119bda9b7c3682829680be9ea329016',
 'jm_w2_status24.c':'67da625465dc6a0dc9e539abe9a8b4d6479dde99',
 'jm_w2_status_wait24.c':'2d55b1cae3e5213444875fbfd4375f56089e1dad',
 'jm_w2_queue_admission24.c':'c424d322814ab9c50aad877e2c275f90a42a2463',
 'jm_w2_data_prepare24.c':'aa572fa279d7860bcdbaa71411983ba4e7743d17',
 'jm_w2_buffer_followup24.c':'83e9b81bddcc98d8a90a501a7f6379550872e5cd',
}
SOURCE_PREFIX='research/boot/phase22/'
LIB_NAME='w01_semantic_w2.lib'
MAX_SOURCE=65536
MAX_OBJECT=262144
MAX_LIB=2*1024*1024
EXPECTED_HAL=('_jm_cread','_jm_xread','_jm_xwrite','_jm_xwrite_PARM_2')
EXPECTED_SDCC_RUNTIME=('__gptrget','__gptrput','__mulint','__mulint_PARM_2')

# A new explicitly selected research source set, not a silent replacement
# of the W08.43 eight-object baseline. Exact independent W01 compile pins.
EXTENSION_COMMIT='7305d76374684461cbdc9e3adf7b8751bec3416f'
EXTENSION_SOURCES={
 'jm_w2_nested_descriptor24.c':'56d8145900d726cc84694996da03e7d99d6ba952',
 'jm_w2_long_submit24.c':'144f8437758ef9e06df6f9565ab9238bd683f95f',
 'jm_w2_d4b3_gate24.c':'f032e23168214c4acd43b840fdfaba1c6b540194',
}
EXTENSION_REL_SHA256={
 'jm_w2_nested_descriptor24.c':'b0205167c9e6b03d097101578fd246d1e7ea0073e51bb55e722434086593ccac',
 'jm_w2_long_submit24.c':'d7de7f0a62fadc3c7aafd88a99a6937793176f1d6d197848347b9b9692f8c19c',
 'jm_w2_d4b3_gate24.c':'637c2b93c39544433fa379e9a27950d457ed2daaaab918b1bf7983da935df022',
}
# W01 Phase24Q/R original-reference evidence at e74cc4b, independently
# compiled two target .rel payloads; a separate optional Native extension.
QR_COMMIT='e74cc4b8474f59edc3b0e91dd4e47cccf4205dae'
QR_SOURCES={
 'jm_w2_irq_completion24.c':'2020201c305add6618e85a89bffbb2d558b5059e',
 'jm_w2_d4c7_effect24.c':'ac629aadd4254a8569ee04adac7eced6610cdeae',
}
QR_REL_SHA256={
 'jm_w2_irq_completion24.c':'928cb87832e364b9f52ede26af797af7c23c78c37c061f3694e9b8b748523d26',
 'jm_w2_d4c7_effect24.c':'27217b51b9d916a561f5d8e3526d9addd512cad4450f6fc2fede24fbf753ac2c',
}
# Phase24T independent original-reference short/primary command branch,
# source blob and small-model REL SHA256 asserted by W01 REPORT_24T.md.
SHORT_COMMIT='10ffd16594d3f4c91dd4a3e72dd4b72f9e4d2f86'
SHORT_SOURCES={
 'jm_w2_short_control24.c':'797201c9436b386a5dbb8553d214993aae976858',
}
SHORT_REL_SHA256={
 'jm_w2_short_control24.c':'418c66ae69892ad73449ba0a5cad2ab1417061cf895231bb12b234b79b5b6b3b',
}
# Phase24V B2EA third original-reference direct D4B3 callsite.
# Source and two exact small-model SDCC REL fingerprints match W01 report.
V_COMMIT='11b42e026685f6c6447fe1da7c5ba8a1e1cda0ef'
V_SOURCES={
 'jm_w2_b2ea_tail24.c':'0f10f44927d6e91c1ec5ae046593130b26308aa7',
}
V_REL_SHA256={
 'jm_w2_b2ea_tail24.c':'13c166964fc9bb50fce241a8649b811802873d7037971fc65790408ee6c5b963',
}
EXTENSION_PINS={
 '24nop':EXTENSION_REL_SHA256,
 '24qr':QR_REL_SHA256,
 '24t':SHORT_REL_SHA256,
 '24v':V_REL_SHA256,
}
SOURCE_SETS={
 '24lm':(W01_COMMIT,SOURCES,LIB_NAME,EXPECTED_HAL,EXPECTED_SDCC_RUNTIME),
 '24nop':(EXTENSION_COMMIT,EXTENSION_SOURCES,'w01_semantic_w2_24nop.lib',
          ('_jm_xread','_jm_xwrite','_jm_xwrite_PARM_2'),('__gptrget','__gptrput')),
 '24qr':(QR_COMMIT,QR_SOURCES,'w01_semantic_w2_24qr.lib',
         ('_jm_xread','_jm_xwrite','_jm_xwrite_PARM_2'),('__gptrget','__gptrput')),
 '24t':(SHORT_COMMIT,SHORT_SOURCES,'w01_semantic_w2_24t.lib',
         ('_jm_xwrite','_jm_xwrite_PARM_2'),()),
 '24v':(V_COMMIT,V_SOURCES,'w01_semantic_w2_24v.lib',
         ('_jm_xread','_jm_xwrite','_jm_xwrite_PARM_2'),()),
}


def validate_symbol_contract(rows,expected_hal=EXPECTED_HAL,expected_runtime=EXPECTED_SDCC_RUNTIME):
    definitions={}
    referenced=set()
    for name,row in rows.items():
        for symbol in row['defines']:
            if symbol=='.__.ABS.':continue
            require(symbol not in definitions,'duplicate target symbol '+symbol+' in '+name+' and '+definitions.get(symbol,''))
            definitions[symbol]=name
        referenced.update(row['references'])
    unresolved=sorted(referenced-set(definitions)-{'.__.ABS.'})
    require(set(unresolved)==set(expected_hal)|set(expected_runtime),
            'new/unexpected linker imports or missing HAL contract: '+repr(unresolved))
    return unresolved

def require(test,reason):
    if not test:raise ValueError(reason)
def sha(data):
    return hashlib.sha256(data).hexdigest()
def blob(data):
    return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
def read_regular(path,limit):
    require(path.is_file() and not path.is_symlink() and path.resolve()==path and path.stat().st_size<=limit,
            'missing/redirected/oversized input: '+path.name)
    with path.open('rb') as f:raw=f.read(limit+1)
    require(0<len(raw)<=limit,'invalid source/object size: '+path.name)
    return raw

def source_bytes(root,source_set="24lm"):
    root=root.resolve(strict=True)
    require(root.is_dir(),'missing W01 source directory')
    rows={}
    for name,digest in SOURCE_SETS[source_set][1].items():
        data=read_regular(root/name,MAX_SOURCE)
        require(blob(data)==digest,'W01 original-source Git blob mismatch: '+name)
        rows[name]=data
    return rows

def symbols(raw,name):
    text=raw.decode('ascii')
    defs=set()
    refs=set()
    for line in text.splitlines():
        m=re.fullmatch(r'S (\S+) (Def|Ref)[0-9a-fA-F]+',line.strip())
        if m:
            (defs if m[2]=='Def' else refs).add(m[1])
    require(defs and any(s.startswith('_jm_') for s in defs),'no target symbol definitions: '+name)
    return defs,refs

def invoke(args,cwd,env,timeout=120):
    p=subprocess.run([str(x) for x in args],cwd=cwd,env=env,capture_output=True,text=True,timeout=timeout)
    require(p.returncode==0,'target compilation/archive failed: '+p.stderr[-1200:]+p.stdout[-700:])
    require('warning' not in (p.stderr+p.stdout).lower(),'compiler warning: '+p.stderr[-800:]+p.stdout[-800:])
    return p

def build(source_root,package_cache,work=None,source_set="24lm",emit_asm=False):
    """Return exact compiled artifacts and source/link manifest. No target image."""
    require(source_set in SOURCE_SETS,"unknown native source set")
    source_commit,sources,lib_name,expected_hal,expected_runtime=SOURCE_SETS[source_set]
    original=source_bytes(source_root,source_set)
    pinned.verify_sources()
    package_cache=package_cache.resolve(strict=True)
    def inner(stage):
        toolroot=pinned.restore_toolchain(stage,package_cache)
        toolbin=toolroot/'bin'
        sdcc=toolbin/'sdcc'
        sdar=toolbin/'sdar'
        lib=toolroot/'share/sdcc'
        environment={k:v for k,v in os.environ.items() if not k.startswith(('ORICO_','PYTHON'))}
        environment.update(PATH=str(toolbin)+os.pathsep+os.environ.get('PATH',os.defpath),
                           SDCC_HOME=str(toolroot),PYTHONDONTWRITEBYTECODE='1',
                           LC_ALL='C')
        ver=invoke([sdcc,'--version'],stage,environment).stdout
        require('4.5.0 #15242' in ver,'wrong SDCC compiler')
        outputs=[]
        for iteration in (1,2):
            wd=stage/('compile-'+str(iteration))
            wd.mkdir()
            rows={}
            defs_all=set()
            refs_all=set()
            for source_name in sorted(original):
                module=wd/Path(source_name).stem
                module.mkdir()
                (module/source_name).write_bytes(original[source_name])
                # Distinct module cwd prevents SDCC -o basename collisions.
                cmd=[sdcc,'-mmcs51','--model-small','--std-c11',
                     '--opt-code-size','--nostdinc',
                     '-I'+str(lib/'include/mcs51'),'-I'+str(lib/'include'),
                     '-c',source_name]
                invoke(cmd,module,environment)
                rel=read_regular(module/Path(source_name).with_suffix('.rel').name,MAX_OBJECT)
                asm=(read_regular(module/Path(source_name).with_suffix('.asm').name,MAX_OBJECT)
                     if emit_asm else None)
                if source_set in EXTENSION_PINS:
                    require(sha(rel)==EXTENSION_PINS[source_set][source_name],
                            'W01 independent compiled-object pin mismatch: '+source_name)
                defs,refs=symbols(rel,source_name)
                rows[source_name]={'data':rel,'digest':sha(rel),'defines':sorted(defs),
                                   'references':sorted(refs)}
                if emit_asm:
                    require(b'.optsdcc -mmcs51 --model-small' in asm,
                            'compiler emitted an unexpected target ASM format')
                    rows[source_name]['asm']=asm
                    rows[source_name]['asm_digest']=sha(asm)
                defs_all|=defs;refs_all|=refs
            # SDCC deterministic archive is linkable without invented HAL stubs.
            archive=wd/lib_name
            copied=[]
            for filename in sorted(rows):
                path=wd/Path(filename).with_suffix('.rel').name
                with path.open('xb') as f:f.write(rows[filename]['data'])
                copied.append(path)
            invoke([sdar,'-rcsD',archive,*copied],wd,environment)
            libdata=read_regular(archive,MAX_LIB)
            members=invoke([sdar,'-t',archive],wd,environment).stdout.splitlines()
            expected=[Path(n).with_suffix('.rel').name for n in sorted(rows)]
            require(members==expected,'unexpected library member order/content')
            unresolved=validate_symbol_contract(rows,expected_hal,expected_runtime)
            outputs.append((rows,libdata,unresolved,members))
        first,second=outputs
        require(first[1]==second[1],'nonreproducible target library')
        require(first[2:]==second[2:],'nonreproducible target symbol table')
        for name in sorted(original):
            require(first[0][name]['data']==second[0][name]['data'],
                    'nonreproducible target object: '+name)
            if emit_asm:
                require(first[0][name]['asm']==second[0][name]['asm'],
                        'nonreproducible emitted target HAL ABI assembly: '+name)
        manifest={
          'schema':1,'kind':'w01-w2-target-relocatable-components',
          'w01_source_commit':source_commit,
          'source_git_blobs':{SOURCE_PREFIX+n:d for n,d in sorted(sources.items())},
          'compiler_source_commit':pinned.PIN,
          'toolchain_package_sha256':pinned.PACKAGES,
          'compiler_version':ver.strip(),
          'target':'mcs51','model':'small','stack_auto':False,
          'real_sdcc_compilation_per_source':2,
          'module_count':len(first[0]),
          'objects':{n:{'source_blob':sources[n],
                        'rel_sha256':first[0][n]['digest'],
                        'rel_bytes':len(first[0][n]['data']),
                        'defined_symbols':first[0][n]['defines'],
                        'referenced_symbols':first[0][n]['references']}
                     for n in sorted(first[0])},
          'archive_name':lib_name,
          'archive_sha256':sha(first[1]),
          'archive_bytes':len(first[1]),
          'archive_members':first[3],
          'unresolved_symbols':first[2],
          'required_unbound_hardware_api':list(expected_hal),
          'required_sdcc_runtime_symbols':list(expected_runtime),
          'hal_and_rom_abi_binding_verified':False,
          'target_placement_verified':False,
          'standalone_firmware_built':False,
          'runtime_complete':False,
          'original_input_used':False,
          'hardware_validated':False,'release_approved':False,'image_exported':False,
        }
        if source_set in EXTENSION_PINS:
            manifest['kind']='w01-w2-target-relocatable-extension'
            manifest['source_set']=source_set
            manifest['independent_w01_rel_sha256']=EXTENSION_PINS[source_set]
            manifest['baseline_eight_modules_replaced']=False
        if emit_asm:
            manifest['real_sdcc_asm_emission_per_source']=2
            for source,row in manifest['objects'].items():
                row['asm_sha256']=first[0][source]['asm_digest']
                row['asm_bytes']=len(first[0][source]['asm'])
        files={lib_name:first[1]}
        files.update({Path(n).with_suffix('.rel').name:first[0][n]['data']
                      for n in sorted(first[0])})
        if emit_asm:
            files.update({Path(n).with_suffix('.asm').name:first[0][n]['asm']
                          for n in sorted(first[0])})
        return files,manifest
    if work is not None:
        work=Path(work).resolve()
        require(work.is_dir(),'missing isolated compiler work directory')
        return inner(work)
    with tempfile.TemporaryDirectory(prefix='w08-native-objects-') as name:
        return inner(Path(name))

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sources',type=Path,required=True)
    p.add_argument('--package-cache',type=Path,required=True)
    p.add_argument('--report-dir',type=Path,required=True)
    p.add_argument('--source-set',choices=sorted(SOURCE_SETS),default='24lm')
    a=p.parse_args(argv)
    try:
        # External use reports compiled artifacts, not target flash images.
        output=a.report_dir.resolve()
        require(not output.exists() and output.parent.is_dir(),'native output must be new')
        files,manifest=build(a.sources,a.package_cache,source_set=a.source_set)
        payload={**files,'w01_objects.json':(json.dumps(manifest,sort_keys=True,indent=2)+'\n').encode()}
        output.mkdir(mode=0o700,exist_ok=False)
        made=[]
        try:
            for n,data in payload.items():
                target=output/n
                with target.open('xb') as f:f.write(data)
                target.chmod(0o600)
                require(target.read_bytes()==data,'object output readback mismatch')
                made.append(target)
        except BaseException:
            for p in made:p.unlink(missing_ok=True)
            output.rmdir()
            raise
        print(json.dumps({'module_count':manifest['module_count'],
                          'archive_sha256':manifest['archive_sha256'],
                          'unresolved_symbols':manifest['unresolved_symbols'],
                          'standalone_firmware_built':False,
                          'output_dir':str(output)},sort_keys=True,indent=2))
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError) as e:
        print('FAIL: '+str(e),file=sys.stderr)
        return 1
    return 0
if __name__=='__main__':sys.exit(main())
