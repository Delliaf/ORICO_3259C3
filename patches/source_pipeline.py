#!/usr/bin/env python3
"""One-shot compile -> register -> pack -> verify workflow for the actual original.

The compiled module bundle and aggregate reports are persisted. Image export
remains governed by the existing independent release gates.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import batch_build as batch
import batch_inputs as inputs
import registered_build as reg
import qualification_guard as guard

HERE=Path(__file__).resolve().parent
LIMIT=65536

def require(ok,msg):
    if not ok: raise ValueError(msg)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def compile_from_pinned_packages(packages,work):
    # The existing compiler performs two independent runs per module, then
    # verifies exact machine bytes and the source/toolchain identity.
    output=work/'modules.json'
    argv=[sys.executable,'-I','-B',str(HERE/'native/ci_compile.py'),
          'build','--package-cache',str(packages),'--output',str(output)]
    env=guard.child_env()
    p=subprocess.run(argv,cwd=HERE,env=env,capture_output=True,text=True,timeout=600)
    require(p.returncode==0,'fresh registered compilation failed: '+p.stderr[-1400:])
    summary=json.loads(p.stdout)
    require(summary['mode']=='build' and summary['module_count']==7
            and summary['source_commit']==reg.p.transfer.PIN
            and summary['original_input_used'] is False
            and summary['packed_image_qualification']=='not-run'
            and summary['release_approved'] is False
            and summary['hardware_validated'] is False,'compiler run result not trusted')
    data=reg.p.transfer.read_bundle(output)
    codes=reg.p.transfer.verify_bundle(data)
    require(len(codes)==7 and summary['module_sha256']=={
            name:digest(body) for name,body in codes.items()},'compiled module identity mismatch')
    return output,summary

def run_pipeline(baseline,manifests,packages,report_dir,standalone_manifest=None,w01_sources=None):
    guard.owner_local()
    dest=reg.destination(report_dir)
    require(manifests.is_dir() and packages.is_dir(),'missing manifests or pinned compiler packages')
    # Cheap preflight, then one immutable input snapshot. Both checks precede
    # fresh compilation or output directory creation.
    inputs.preflight(manifests)
    package_digests=reg.p.transfer.PACKAGES
    for name,pin in package_digests.items():
        path=packages/name
        require(path.is_file() and path.resolve()==path and path.stat().st_size<=64*1024*1024,
                'pinned compiler package missing/redirected: '+name)
        with path.open('rb') as f:data=f.read(64*1024*1024+1)
        require(digest(data)==pin,'compiler package hash mismatch: '+name)
    # The current first-trial feature candidate is a separate pinned manifest;
    # it is not mislabelled as another compiled Hybrid module or G2 approval.
    standalone=None
    if standalone_manifest is not None:
        sys.path.insert(0,str(HERE/'native'))
        import standby_scope_review as standby_tool
        manifest=standby_tool.pinned_manifest(standalone_manifest)
    native_build=None
    if w01_sources is not None:
        sys.path.insert(0,str(HERE/'native'))
        import w01_object_build as native_build
        native_build.source_bytes(w01_sources)
    raw,original=reg.load_input(baseline)
    if standalone_manifest is not None:
        standalone=standby_tool.review(raw,manifest)
        require(standalone['candidate_sha256']==standby_tool.EXPECTED and
                standalone['spi_changed_bytes']==38 and
                standalone['full_G2_qualified'] is False and
                standalone['image_exported'] is False and
                standalone['release_approved'] is False,'standalone scope mismatch')
    with tempfile.TemporaryDirectory(prefix='w08-source-build-',dir=dest.parent) as name:
        work=Path(name)
        module_path,compiler=compile_from_pinned_packages(packages.resolve(),work)
        compiled_bytes=module_path.read_bytes()
        require(len(compiled_bytes)<=LIMIT,'compiled module transfer too large')
        # All ten registered actual images reconstructed in memory. There is
        # deliberately no write path for modified firmware candidates here.
        first=batch.batch(raw,original,manifests,module_path)
        second=batch.batch(raw,original,manifests,module_path)
        batch_bytes=batch.canonical(first)
        require(batch_bytes==batch.canonical(second),'packed image/reports not reproducible')
        batch.validate_report(first)
        require(first['profile_count']==10 and
                all(x['bundle_origin'] in ('external-verified-bytes','none')
                    for x in first['profiles'].values()),'compiler bundle not applied')
        native_files={}
        native_manifest=None
        if native_build is not None:
            native_files,native_manifest=native_build.build(w01_sources,packages)
            require(native_manifest['module_count']==8 and
                    native_manifest['standalone_firmware_built'] is False and
                    native_manifest['target_placement_verified'] is False and
                    native_manifest['hal_and_rom_abi_binding_verified'] is False,
                    'unqualified W01 component manifest')
        compiler_bytes=batch.canonical(compiler)
        attestation={'schema':1,'kind':'compiled-registered-batch','baseline_sha256':guard.BASELINE,
                     'input_sha256':original['input_file_sha256'],
                     'source_commit':reg.p.transfer.PIN,
                     'compiler_package_sha256':package_digests,
                     'compiled_module_count':7,
                     'compiled_module_bundle_sha256':digest(compiled_bytes),
                     'compiler_summary_sha256':digest(compiler_bytes),
                     'registered_batch_sha256':digest(batch_bytes),
                     'registered_profiles':sorted(first['profiles']),
                     'reproducible_compilation':True,
                     'reproducible_packing':True,
                     'fresh_compiler_executed_this_invocation':True,
                     'runtime_validation':'historical-profile-pack-and-checksums',
                     'full_target_firmware_built':False,
                     'full_G2_qualification':False,
                     'image_exported':False,
                     'hardware_validated':False,'release_approved':False,
                     'formal_open_blockers':first['audit_export_hold']['open_blockers']}
        if standalone is not None:
            attestation['standalone_no_auto_standby']={
                'candidate_sha256':standalone['candidate_sha256'],
                'manifest_blob':standalone['manifest_blob'],
                'spi_changed_bytes':standalone['spi_changed_bytes'],
                'included_in_registered_profiles':False,
                'image_exported':False,'release_approved':False}
        if native_manifest is not None:
            attestation['w01_w2_relocatable_components']={
                'source_commit':native_manifest['w01_source_commit'],
                'module_count':native_manifest['module_count'],
                'archive_sha256':native_manifest['archive_sha256'],
                'unresolved_symbols':native_manifest['unresolved_symbols'],
                'linked_into_original_firmware':False,
                'real_hal_binding_proven':False,
                'target_placement_proven':False}
        payload={'modules.json':compiled_bytes,
                 'compiler.json':compiler_bytes,
                 'batch.json':batch_bytes,
                 'pipeline.json':batch.canonical(attestation)}
        if standalone is not None:
            payload['standalone.json']=batch.canonical(standalone)
        if native_manifest is not None:
            payload['w01_objects.json']=batch.canonical(native_manifest)
            # The deterministic .lib keeps its exact archive name for the
            # downstream target linker; individual .rel files are prefixed to
            # avoid clashes with legacy generated source/target objects.
            payload.update({name if name==native_manifest['archive_name'] else 'w01_'+name:data
                            for name,data in native_files.items()})
        dest.mkdir(mode=0o700,exist_ok=False)
        created=[]
        try:
            for n,data in payload.items():
                target=dest/n
                reg.write_file(target,data)
                created.append(target)
            # Verify the exact saved bundle and saved report against the same
            # immutable reconstruction before returning success.
            saved=reg.p.transfer.read_bundle(dest/'modules.json')
            reg.p.transfer.verify_bundle(saved)
            require(batch.read_report(dest/'batch.json')==batch_bytes,'saved batch mismatch')
            require((dest/'pipeline.json').read_bytes()==batch.canonical(attestation),
                    'saved pipeline mismatch')
            # Validate the complete persisted handoff against the independent
            # in-memory digest inventory, including every native object.
            import source_artifacts
            verified=source_artifacts.inspect(dest,digest(payload['pipeline.json']),
                digest(payload['w01_objects.json']) if native_manifest is not None else None,
                digest(payload['standalone.json']) if standalone is not None else None)
            require(verified['files_sha256']=={n:digest(v) for n,v in payload.items()},
                    'saved build artifact inventory mismatch')
        except BaseException:
            for p in reversed(created):p.unlink(missing_ok=True)
            dest.rmdir()
            raise
    return {'pipeline':attestation,
            'saved_directory':str(dest),
            'files_sha256':{name:digest(data) for name,data in payload.items()}}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('baseline',type=Path)
    p.add_argument('--manifest-dir',type=Path,required=True)
    p.add_argument('--package-cache',type=Path,required=True)
    p.add_argument('--report-dir',type=Path,required=True)
    p.add_argument('--standalone-manifest',type=Path,help='pinned W05 No Auto Standby report-only feature candidate')
    p.add_argument('--w01-sources-dir',type=Path,help='eight exact W01 semantic C modules compiled to linkable .rel/.lib (not yet firmware)')
    a=p.parse_args(argv)
    try:
        result=run_pipeline(a.baseline,a.manifest_dir,a.package_cache,a.report_dir,a.standalone_manifest,a.w01_sources_dir)
        print(json.dumps(result,sort_keys=True,indent=2))
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError,json.JSONDecodeError) as e:
        print('FAIL: '+str(e),file=sys.stderr)
        return 1
    return 0
if __name__=='__main__':sys.exit(main())
