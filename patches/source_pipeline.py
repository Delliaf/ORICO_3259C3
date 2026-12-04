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

def run_pipeline(baseline,manifests,packages,report_dir,standalone_manifest=None,w01_sources=None,w01_extension_sources=None,probe_native_link=False,w01_qr_sources=None,w01_short_sources=None,w01_v_sources=None,capture_native_abi=False,audit_w2_append_tail=False):
    guard.owner_local()
    require(w01_extension_sources is None or w01_sources is not None,
            'Native extension requires pinned base W01 sources')
    require(not probe_native_link or w01_extension_sources is not None,
            'Native linker probe requires both source sets')
    require(w01_qr_sources is None or w01_extension_sources is not None,
            'Phase24QR requires both earlier W01 source sets')
    require(w01_short_sources is None or w01_qr_sources is not None,
            'Phase24T short control requires all three preceding W01 source sets')
    require(w01_v_sources is None or w01_short_sources is not None,
            'Phase24V B2EA requires all four preceding W01 source sets')
    require(not capture_native_abi or (w01_v_sources is not None and probe_native_link),
            'Native compiler ABI capture requires all five W01 source sets and real link probe')
    require(not audit_w2_append_tail or capture_native_abi,
            'Native W2 append-tail audit requires full real compiler ABI capture')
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
        if w01_extension_sources is not None:
            native_build.source_bytes(w01_extension_sources,'24nop')
        if w01_qr_sources is not None:
            native_build.source_bytes(w01_qr_sources,'24qr')
        if w01_short_sources is not None:
            native_build.source_bytes(w01_short_sources,'24t')
        if w01_v_sources is not None:
            native_build.source_bytes(w01_v_sources,'24v')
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
            native_files,native_manifest=native_build.build(w01_sources,packages,emit_asm=capture_native_abi)
            require(native_manifest['module_count']==8 and
                    native_manifest['standalone_firmware_built'] is False and
                    native_manifest['target_placement_verified'] is False and
                    native_manifest['hal_and_rom_abi_binding_verified'] is False,
                    'unqualified W01 component manifest')
        extension_files={}
        extension_manifest=None
        qr_files={}
        qr_manifest=None
        short_files={}
        short_manifest=None
        v_files={}
        v_manifest=None
        prelink_report=None
        prelink_bytes=None
        abi_files={}
        abi_report=None
        abi_bytes=None
        placement_report=None
        placement_bytes=None
        if w01_extension_sources is not None:
            extension_files,extension_manifest=native_build.build(
                w01_extension_sources,packages,source_set='24nop',emit_asm=capture_native_abi)
            require(extension_manifest['module_count']==3
                    and extension_manifest['source_set']=='24nop'
                    and extension_manifest['baseline_eight_modules_replaced'] is False
                    and extension_manifest['standalone_firmware_built'] is False
                    and extension_manifest['target_placement_verified'] is False
                    and extension_manifest['hal_and_rom_abi_binding_verified'] is False,
                    'unqualified 24NOP source extension')
            if w01_qr_sources is not None:
                qr_files,qr_manifest=native_build.build(
                    w01_qr_sources,packages,source_set='24qr',emit_asm=capture_native_abi)
                require(qr_manifest['module_count']==2
                        and qr_manifest['source_set']=='24qr'
                        and qr_manifest['baseline_eight_modules_replaced'] is False
                        and qr_manifest['standalone_firmware_built'] is False
                        and qr_manifest['target_placement_verified'] is False
                        and qr_manifest['hal_and_rom_abi_binding_verified'] is False,
                        'unqualified 24QR source extension')
            if w01_short_sources is not None:
                short_files,short_manifest=native_build.build(
                    w01_short_sources,packages,source_set='24t',emit_asm=capture_native_abi)
                require(short_manifest['module_count']==1
                        and short_manifest['source_set']=='24t'
                        and short_manifest['baseline_eight_modules_replaced'] is False
                        and short_manifest['standalone_firmware_built'] is False
                        and short_manifest['target_placement_verified'] is False
                        and short_manifest['hal_and_rom_abi_binding_verified'] is False,
                        'unqualified 24T source extension')
            if w01_v_sources is not None:
                v_files,v_manifest=native_build.build(
                    w01_v_sources,packages,source_set='24v',emit_asm=capture_native_abi)
                require(v_manifest['module_count']==1
                        and v_manifest['source_set']=='24v'
                        and v_manifest['baseline_eight_modules_replaced'] is False
                        and v_manifest['standalone_firmware_built'] is False
                        and v_manifest['target_placement_verified'] is False
                        and v_manifest['hal_and_rom_abi_binding_verified'] is False,
                        'unqualified 24V source extension')
            # Assemble independently verified component-only directories for
            # the real archive/member/runtime check and optional SDCC link.
            # These paths remain transient; no image leaves the build staging.
            import native_inputs
            base_group=work/'native-24lm-components'
            extra_group=work/'native-24nop-components'
            groups=[
                (base_group,native_files,native_manifest),
                (extra_group,extension_files,extension_manifest)]
            qr_group=None
            if qr_manifest is not None:
                qr_group=work/'native-24qr-components'
                groups.append((qr_group,qr_files,qr_manifest))
            short_group=None
            if short_manifest is not None:
                short_group=work/'native-24t-components'
                groups.append((short_group,short_files,short_manifest))
            v_group=None
            if v_manifest is not None:
                v_group=work/'native-24v-components'
                groups.append((v_group,v_files,v_manifest))
            for root,files,manifest in groups:
                root.mkdir()
                for filename,body in files.items():
                    if filename.endswith('.asm'):
                        require(capture_native_abi,'assembly output without ABI request')
                        require('w01_abi_'+filename not in abi_files,
                                'duplicate pinned compiler-assembly filename')
                        abi_files['w01_abi_'+filename]=body
                    else:
                        (root/filename).write_bytes(body)
                (root/'w01_objects.json').write_bytes(batch.canonical(manifest))
            prelink_report=native_inputs.prepare(
                base_group,digest(batch.canonical(native_manifest)),
                extra_group,digest(batch.canonical(extension_manifest)),
                packages.resolve(),probe_link=probe_native_link,
                qr_extension=qr_group,
                qr_pin=digest(batch.canonical(qr_manifest)) if qr_manifest else None,
                short_extension=short_group,
                short_pin=digest(batch.canonical(short_manifest)) if short_manifest else None,
                v_extension=v_group,
                v_pin=digest(batch.canonical(v_manifest)) if v_manifest else None)
            require(prelink_report['source_module_count']==11+(2 if qr_manifest else 0)+(1 if short_manifest else 0)+(1 if v_manifest else 0)
                    and prelink_report['all_archive_member_bytes_verified'] is True
                    and prelink_report['target_link_attempted'] is probe_native_link
                    and prelink_report['full_target_firmware_built'] is False
                    and prelink_report['image_exported'] is False
                    and (not probe_native_link or
                         prelink_report['provisional_link_diagnostic']['link_completed'] is False),
                    'not a qualified Native prelink inspection')
            prelink_bytes=batch.canonical(prelink_report)
            if capture_native_abi:
                import native_abi
                asm={Path(name.removeprefix('w01_abi_')).with_suffix('.c').name:raw
                     for name,raw in abi_files.items()}
                rel_rows={name:row for group in prelink_report['groups']
                          for name,row in group['objects'].items()}
                require(len(asm)==len(rel_rows)==15,
                        'incomplete 15-source native ABI caller assembly inventory')
                for _root,_files,manifest in groups:
                    require(manifest['real_sdcc_asm_emission_per_source']==2,
                            'compiler did not repeat Native assembly generation')
                    for source,row in manifest['objects'].items():
                        asmraw=asm[source]
                        require(digest(asmraw)==row['asm_sha256']
                                and len(asmraw)==row['asm_bytes'],
                                'SDCC assembly digest does not match source manifest: '+source)
                abi_report=native_abi.make(
                    asm,rel_rows,prelink_report['binding_graph'])
                require(abi_report['emitted_hal_callsite_count']==312
                        and abi_report['xwrite_second_param_mov_count']==181
                        and abi_report['dptr_prelude_observed_count']==312
                        and abi_report['complete_native_image_built'] is False,
                        'actual source compiler ABI output drift requires review')
                abi_bytes=batch.canonical(abi_report)
                if audit_w2_append_tail:
                    import native_placement
                    actual_areas={name:row['areas']
                                  for group in prelink_report['groups']
                                  for name,row in group['objects'].items()}
                    placement_report=native_placement.audit(
                        actual_areas,
                        prelink_report['unlinked_area_declarations']['code_bytes_sum'])
                    require(placement_report['native_cseg_excess_over_maximum_tail_bytes']==743
                            and placement_report['append_only_preserving_entire_original_window_fits'] is False
                            and placement_report['image_exported'] is False
                            and placement_report['physical_w2_code_map_verified'] is False,
                            'incorrect or promoted Native W2 append-only placement evidence')
                    placement_bytes=batch.canonical(placement_report)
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
        if placement_report is not None:
            attestation['native_w2_append_audit']={
                'report_sha256':digest(placement_bytes),
                'original_ghidra_w2_code_sha256':placement_report['reference_provenance']['original_w2_code_sha256'],
                'reference_git_blob':placement_report['reference_provenance']['source_git_blob'],
                'native_unlinked_cseg_declared_bytes':placement_report['native_unlinked_cseg_declared_bytes'],
                'append_only_excess_bytes':placement_report['native_cseg_excess_over_maximum_tail_bytes'],
                'append_only_fits':False,
                'real_physical_placement_proven':False,
                'original_tail_known_unused':False,
                'target_image_exported':False}
        if abi_report is not None:
            attestation['native_compiler_abi']={
                'report_sha256':digest(abi_bytes),
                'emitted_hal_callsite_count':abi_report['emitted_hal_callsite_count'],
                'pinned_asm_files':len(abi_files),
                'actual_compiler_assembly_witness':True,
                'qualified_external_hal_abi':False,
                'qualified_rom_abi':False,
                'physical_memory_mapping_verified':False,
                'image_exported':False}
        if native_manifest is not None:
            attestation['w01_w2_relocatable_components']={
                'source_commit':native_manifest['w01_source_commit'],
                'module_count':native_manifest['module_count'],
                'archive_sha256':native_manifest['archive_sha256'],
                'unresolved_symbols':native_manifest['unresolved_symbols'],
                'linked_into_original_firmware':False,
                'real_hal_binding_proven':False,
                'target_placement_proven':False}
        if v_manifest is not None:
            attestation['w01_w2_relocatable_b2ea']={
                'source_commit':v_manifest['w01_source_commit'],
                'module_count':v_manifest['module_count'],
                'manifest_sha256':digest(batch.canonical(v_manifest)),
                'archive_sha256':v_manifest['archive_sha256'],
                'unresolved_symbols':v_manifest['unresolved_symbols'],
                'replaces_24lm':False,
                'replaces_24nop':False,
                'replaces_24qr':False,
                'replaces_24t':False,
                'linked_into_original_firmware':False,
                'real_hal_binding_proven':False,
                'target_placement_proven':False}
        if short_manifest is not None:
            attestation['w01_w2_relocatable_short']={
                'source_commit':short_manifest['w01_source_commit'],
                'module_count':short_manifest['module_count'],
                'manifest_sha256':digest(batch.canonical(short_manifest)),
                'archive_sha256':short_manifest['archive_sha256'],
                'unresolved_symbols':short_manifest['unresolved_symbols'],
                'replaces_24lm':False,
                'replaces_24nop':False,
                'replaces_24qr':False,
                'linked_into_original_firmware':False,
                'real_hal_binding_proven':False,
                'target_placement_proven':False}
        if qr_manifest is not None:
            attestation['w01_w2_relocatable_qr']={
                'source_commit':qr_manifest['w01_source_commit'],
                'module_count':qr_manifest['module_count'],
                'manifest_sha256':digest(batch.canonical(qr_manifest)),
                'archive_sha256':qr_manifest['archive_sha256'],
                'unresolved_symbols':qr_manifest['unresolved_symbols'],
                'replaces_24lm':False,
                'replaces_24nop':False,
                'linked_into_original_firmware':False,
                'real_hal_binding_proven':False,
                'target_placement_proven':False}
        if extension_manifest is not None:
            attestation['w01_w2_relocatable_extension']={
                'source_commit':extension_manifest['w01_source_commit'],
                'module_count':extension_manifest['module_count'],
                'manifest_sha256':digest(batch.canonical(extension_manifest)),
                'archive_sha256':extension_manifest['archive_sha256'],
                'unresolved_symbols':extension_manifest['unresolved_symbols'],
                'replaces_24lm':False,
                'linked_into_original_firmware':False,
                'real_hal_binding_proven':False,
                'target_placement_proven':False}
            attestation['native_prelink']={
                'report_sha256':digest(prelink_bytes),
                'source_module_count':11+(2 if qr_manifest else 0)+(1 if short_manifest else 0)+(1 if v_manifest else 0),
                'binding_graph_sha256':digest(batch.canonical(prelink_report['binding_graph'])),
                'runtime_provider_symbols':sorted(prelink_report['runtime_provider_evidence']['direct_provider_symbols']),
                'actual_link_attempted':probe_native_link,
                'qualified_target_link':False,
                'native_image_exported':False}
        payload={'modules.json':compiled_bytes,
                 'compiler.json':compiler_bytes,
                 'batch.json':batch_bytes,
                 'pipeline.json':batch.canonical(attestation)}
        if abi_bytes is not None:
            payload['native_compiler_abi.json']=abi_bytes
            payload.update(abi_files)
        if placement_bytes is not None:
            payload['native_w2_tail_capacity.json']=placement_bytes
        if standalone is not None:
            payload['standalone.json']=batch.canonical(standalone)
        if native_manifest is not None:
            payload['w01_objects.json']=batch.canonical(native_manifest)
            # The deterministic .lib keeps its exact archive name for the
            # downstream target linker; individual .rel files are prefixed to
            # avoid clashes with legacy generated source/target objects.
            payload.update({name if name==native_manifest['archive_name'] else 'w01_'+name:data
                            for name,data in native_files.items() if not name.endswith('.asm')})
        if extension_manifest is not None:
            payload['w01_24nop_objects.json']=batch.canonical(extension_manifest)
            payload['native_prelink.json']=prelink_bytes
            payload.update({name if name==extension_manifest['archive_name']
                            else 'w01_24nop_'+name:data
                            for name,data in extension_files.items() if not name.endswith('.asm')})
        if qr_manifest is not None:
            payload['w01_24qr_objects.json']=batch.canonical(qr_manifest)
            payload.update({name if name==qr_manifest['archive_name']
                            else 'w01_24qr_'+name:data
                            for name,data in qr_files.items() if not name.endswith('.asm')})
        if short_manifest is not None:
            payload['w01_24t_objects.json']=batch.canonical(short_manifest)
            payload.update({name if name==short_manifest['archive_name']
                            else 'w01_24t_'+name:data
                            for name,data in short_files.items() if not name.endswith('.asm')})
        if v_manifest is not None:
            payload['w01_24v_objects.json']=batch.canonical(v_manifest)
            payload.update({name if name==v_manifest['archive_name']
                            else 'w01_24v_'+name:data
                            for name,data in v_files.items() if not name.endswith('.asm')})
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
    p.add_argument('--w01-extension-sources-dir',type=Path,
                   help='three additional pinned Phase24NOP modules, requires --w01-sources-dir')
    p.add_argument('--probe-native-link',action='store_true',
                   help='actual incomplete SDCC linker diagnostic; requires 24LM+24NOP; no image export')
    p.add_argument('--w01-qr-sources-dir',type=Path,
                   help='optional pinned 24Q/R original-reference semantic C modules; requires earlier W01 sets')
    p.add_argument('--w01-short-sources-dir',type=Path,
                   help='optional pinned Phase24T short control source module; requires earlier three W01 sets')
    p.add_argument('--w01-v-sources-dir',type=Path,
                   help='optional pinned Phase24V B2EA original-reference source; requires prior four W01 sets')
    p.add_argument('--capture-native-abi',action='store_true',
                   help='save actual compiler-generated ASM and check caller-side HAL ABI, no external HAL or image; requires all five sets and link probe')
    p.add_argument('--audit-w2-append-tail',action='store_true',
                   help='prove append-only whole original W2+15 unlinked Native CSEG cannot fit one 64KiB logical CODE space; requires capture-native-abi')
    a=p.parse_args(argv)
    try:
        result=run_pipeline(a.baseline,a.manifest_dir,a.package_cache,a.report_dir,a.standalone_manifest,a.w01_sources_dir,a.w01_extension_sources_dir,a.probe_native_link,a.w01_qr_sources_dir,a.w01_short_sources_dir,a.w01_v_sources_dir,a.capture_native_abi,a.audit_w2_append_tail)
        print(json.dumps(result,sort_keys=True,indent=2))
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError,json.JSONDecodeError) as e:
        print('FAIL: '+str(e),file=sys.stderr)
        return 1
    return 0
if __name__=='__main__':sys.exit(main())
