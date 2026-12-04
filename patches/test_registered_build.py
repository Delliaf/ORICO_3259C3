"""Registered builder tests. No original access without explicit owner-local paths."""
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import registered_build as b

BASELINE = os.environ.get('ORICO_BASELINE')
W05 = os.environ.get('ORICO_W05_MANIFEST_DIR')
PHASE16 = os.environ.get('ORICO_PHASE16')


def reference_report():
    return {'profile': 'original-reference', 'output_policy': 'reference', 'release_approved': False, 'image_exported': False}



def historical_fixture(digest):
    # Synthetic declaration only. No original, historical execution or physical evidence.
    negative={'release_approved':False,'hardware_validated':False}
    row={**negative,'mode':'nas-classic','profile':'exp05','reproducible_repack':True,
         'research_only':True,'standalone_native':False,'local_output_requested':False,
         'structural':{'output_sha256':digest,'configuration_preserved':True,'crc_after':{'outer':[0]*10,'inner':[0]*2}},
         'qualification':{**negative,'image_exported':False,'in_memory_image_sha256':digest,'configuration_preserved':True,
                          'outer_crc_count':10,'inner_checksum_count':2,'selected_native_modules':[],
                          'status':'hypothesis-not-approved','parking_regression':{'repeat_native_reports_identical':True},
                          'session_regression':{'identical_results':True},
                          'w03_regression':{'synthetic_capacity_check_passed':True,'capacity_table_freshness_proven':False},
                          'w04_regression':{'full_state_bus_match':True,'physical_durability_proven':False}},
         'historical_abi14':{'identical_results':True},'current_emulator':{'identical_results':True},
         'placement_regression':{'state_match_except_steps':True,'caller_negative_view_rejected':True}}
    return {**negative,'schema':1,'native':{'state':'blocked','standalone_native':False,'output_created':False},
            'profiles':{'nas-classic':row}}

class SourceOnly(unittest.TestCase):
    def test_catalog(self):
        c=b.catalog(); self.assertEqual(len(c['profiles']),10); self.assertEqual(len(c['modules']),7)
        self.assertEqual(len({r['sha256'] for r in c['profiles'].values()}),10)
        self.assertTrue(all(not r['release_approved'] for r in c['profiles'].values()))
        self.assertEqual(c['nas-native']['state'],'blocked')
        self.assertTrue(all(r['output_policy']=='report-only' for n,r in c['profiles'].items() if n!='original-reference'))
        self.assertEqual(c['profiles']['original-reference']['output_policy'],'reference')
        self.assertEqual(set(c['profiles']['joint-exp05']['formal_blockers']),set(b.guard.F05_PACKED)|{b.guard.F03_BLOCKER})
        self.assertEqual(c['profiles']['classic-e2']['formal_blockers'],list(b.guard.F05_PACKED))
        self.assertTrue(all(m['fresh_compile']=='verified-at-INFRA-TASK-17-003-pin' and not m['this_invocation_fresh_compile'] for m in c['modules']))
        self.assertEqual(len(c['audit_export_hold']['open_blockers']),4)

    def test_source_bundle(self):
        codes=b.p.transfer.verify_bundle(b.p.recovered_bundle())
        self.assertEqual(sum(map(len,codes.values())),261)
        bad=b.p.recovered_bundle();bad['modules'][0]['code_hex']='00'+bad['modules'][0]['code_hex'][2:]
        with self.assertRaises(ValueError): b.p.transfer.verify_bundle(bad)

    def test_manifest_required_or_wrong(self):
        with self.assertRaises(ValueError): b.load_manifest('classic-e2',None)
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/b.W05['classic-e2'][0];path.write_text('{}')
            with self.assertRaises(ValueError): b.load_manifest('classic-e2',Path(d))

    @patch.object(b.p.legacy,'SHA',b.p.legacy.sha(bytes(0x80000)))
    def test_output_policy_and_exclusivity(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);dest=root/'ref';report=reference_report();data=bytes(0x80000)
            result=b.output(dest,data,report,binary=True)
            self.assertTrue(result['image_exported']);self.assertEqual((dest/'ORIGINAL_REFERENCE.bin').read_bytes(),data)
            self.assertFalse(report['image_exported']);self.assertEqual(json.loads((dest/'report.json').read_text()),result)
            self.assertEqual((dest/'SHA256SUMS.txt').read_text(),b.p.legacy.sha(data)+'  ORIGINAL_REFERENCE.bin\n')
            with self.assertRaises(ValueError): b.output(dest,b'other',report,binary=True)
            self.assertEqual((dest/'ORIGINAL_REFERENCE.bin').read_bytes(),data)
            with self.assertRaises(ValueError): b.output(root/'wrong-reference',b'wrong',report,binary=True)
            self.assertFalse((root/'wrong-reference').exists())
            for profile in (name for name in b.PROFILES if name!='original-reference'):
                r={**report,'profile':profile,'output_policy':'full-qualifier-only','export_gate_passed':True}
                with self.assertRaises(ValueError): b.output(root/profile,data,r,binary=True)
                self.assertFalse((root/profile).exists())
            r={**report,'profile':'joint-exp05','output_policy':'report-only','export_gate_passed':True}
            with self.assertRaises(ValueError): b.output(root/'joint',data,r,binary=True)
            b.output(root/'report',data,r);self.assertEqual({x.name for x in (root/'report').iterdir()},{'report.json'})
            with self.assertRaises(ValueError): b.destination(b.ROOT/'new-output')

    @patch.object(b.p.legacy,'SHA',b.p.legacy.sha(bytes(0x80000)))
    def test_output_failure_cleanup(self):
        with tempfile.TemporaryDirectory() as d:
            dest=Path(d)/'result'; real=b.write_file
            def fail(path,data):
                if path.name=='report.json': raise OSError('injected write failure')
                real(path,data)
            with patch.object(b,'write_file',side_effect=fail):
                with self.assertRaises(OSError): b.output(dest,bytes(0x80000),reference_report(),binary=True)
            self.assertFalse(dest.exists())

    def test_qualifier_contract(self):
        digest=b.p.PROFILES['classic-exp05'][2]
        r=historical_fixture(digest)
        b.validate_full('classic-exp05',r,digest)
        for mutate in (lambda x:x.update(release_approved=True),lambda x:x['profiles']['nas-classic'].update(qualification={}),
                       lambda x:x['profiles']['nas-classic']['structural'].update(output_sha256='0'*64),
                       lambda x:x['profiles']['nas-classic']['structural']['crc_after'].update(inner=[]),
                       lambda x:x['profiles']['nas-classic'].update(historical_abi14={'identical_results':False}),
                       lambda x:x['profiles']['nas-classic']['qualification'].update(image_exported=True)):
            bad=copy.deepcopy(r);mutate(bad)
            with self.assertRaises((ValueError,KeyError)):b.validate_full('classic-exp05',bad,digest)
        self.assertIn('cross_complete.py',b.full_command('joint-exp05',Path('input'),Path('env'))[2])
        with self.assertRaises(ValueError):b.full_command('classic-e2',Path('input'),Path('env'))
        # Failure cannot be turned into a successful qualification by stdout.
        with patch.object(b.guard,'run_full',return_value=subprocess.CompletedProcess([],1,json.dumps(r),'injected failure')):
            with self.assertRaisesRegex(ValueError,'injected failure'):b.qualify('classic-exp05',b'fixture',Path('env'),b'not-an-image',{})

    def test_cli_dispatch(self):
        cli=[sys.executable,'-B',str(b.HERE/'nas_build.py')]
        result=subprocess.run([*cli,'profiles'],capture_output=True,text=True,check=True)
        self.assertEqual(json.loads(result.stdout),b.catalog())
        result=subprocess.run([*cli,'pack','nas-native','does-not-exist'],capture_output=True,text=True)
        self.assertNotEqual(result.returncode,0);self.assertIn('Mask ROM',result.stderr)
        result=subprocess.run([*cli,'doctor'],capture_output=True,text=True,check=True)
        self.assertTrue(json.loads(result.stdout)['offline_pack_requires_only_python'])
        # Legacy syntax remains present; this doesn't execute historical suites.
        self.assertIn('evaluate-exp02',subprocess.run([*cli,'--help'],capture_output=True,text=True,check=True).stdout)
        self.assertIn('build',subprocess.run([*cli,'compile-modules','--help'],capture_output=True,text=True,check=True).stdout)
        self.assertIn('--fetch-missing',subprocess.run([*cli,'prepare-cache','--help'],capture_output=True,text=True,check=True).stdout)


    def test_dependency_cache(self):
        import hashlib
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);lock={'sources':[],'packages':[]}
            for k,n in (('sources',250),('packages',3)):
                for i in range(n):
                    rel=f'{k}/{i}';path=root/rel;path.parent.mkdir(exist_ok=True)
                    data=rel.encode();path.write_bytes(data)
                    lock[k].append({'path':rel,**({'sha':b.guard.blob(data)} if k=='sources' else {'sha256':hashlib.sha256(data).hexdigest()})})
            good=b.guard.verify_cache(root,lock)
            self.assertEqual((good['verified_sources'],good['verified_packages']),(250,3))
            self.assertFalse(good['existing_extracted_toolchain_trusted'])
            (root/'environment.json').write_text('{"verified_sources":250,"verified_packages":3}')
            (root/'sources/249').write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError,'hash mismatch'):b.guard.verify_cache(root,lock)
            (root/'sources/249').write_bytes(b'sources/249')
            (root/'packages/2').unlink()
            with self.assertRaisesRegex(ValueError,'missing'):b.guard.verify_cache(root,lock)
            (root/'packages/2').write_bytes(b'wrong')
            with self.assertRaisesRegex(ValueError,'hash mismatch'):b.guard.verify_cache(root,lock)
            (root/'packages/2').write_bytes(b'packages/2')
            bad=copy.deepcopy(lock);bad['sources'].append(bad['sources'][0])
            with self.assertRaisesRegex(ValueError,'duplicate'):b.guard.verify_cache(root,bad)
            bad=copy.deepcopy(lock);bad['sources'][0]['path']='../outside'
            with self.assertRaisesRegex(ValueError,'invalid'):b.guard.verify_cache(root,bad)
            try:
                (root/'sources/249').unlink();(root/'sources/249').symlink_to(root/'sources/248')
            except OSError:
                pass  # symlink creation may be denied on Windows
            else:
                with self.assertRaisesRegex(ValueError,'redirected'):b.guard.verify_cache(root,lock)

    def test_pin_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'lock';path.write_bytes(b'known fixture')
            self.assertEqual(b.guard.read_pinned(path,b.guard.blob(b'known fixture')),b'known fixture')
            path.write_bytes(b'modified fixture')
            with self.assertRaisesRegex(ValueError,'source pin mismatch'):b.guard.read_pinned(path,b.guard.blob(b'known fixture'))

    def test_ci_refusals(self):
        cli=[sys.executable,'-B',str(b.HERE/'nas_build.py')]
        env={**os.environ,'GITHUB_ACTIONS':'true','ORICO_BASELINE':'must-not-read'}
        for args in (['check-input','must-not-read'],['pack','original-reference','must-not-read'],
                     ['verify-image','original-reference','must-not-read','must-not-read'],
                     ['qualify-registered','joint-exp05','must-not-read','--environment-root','missing'],
                     ['selftest','--baseline','must-not-read'],['original-reference','must-not-read']):
            result=subprocess.run([*cli,*args],env=env,capture_output=True,text=True)
            self.assertNotEqual(result.returncode,0);self.assertIn('owner-local inputs forbidden',result.stderr)
        self.assertEqual(subprocess.run([*cli,'profiles'],env=env,capture_output=True).returncode,0)
        self.assertEqual(subprocess.run([*cli,'compile-modules','--help'],env=env,capture_output=True).returncode,0)
        with self.assertRaises(ValueError):b.guard.owner_local({'GITHUB_RUN_ID':'123'})
        b.guard.owner_local({'CI':'true'})  # generic local harness marker is not GitHub Actions

    def test_fresh_snapshot_contract(self):
        import hashlib
        data=bytes(0x80000);calls=[];paths=[]
        with tempfile.TemporaryDirectory() as d:
            cache=Path(d);(cache/'environment.json').write_text('untrusted metadata')
            def factory(name,raw,restored):
                self.assertEqual(raw.read_bytes(),data);self.assertTrue(restored.is_dir())
                self.assertNotEqual(restored,cache);paths.extend((raw,restored));return [sys.executable,'-B',str(b.HERE/'experiments/qualify.py'),str(raw),str(restored)]
            def child(args,**kw):
                self.assertNotIn('PYTHONPATH',kw['env']);self.assertNotIn('ORICO_BASELINE',kw['env'])
                calls.append(args)
                self.assertEqual(Path(args[2]).parents[2],kw['cwd'])
                self.assertNotEqual(Path(args[2]).parents[2],b.ROOT)
                self.assertTrue(Path(args[2]).is_file())
                paths.append(kw['cwd'])
                if len(calls)==1:
                    self.assertEqual(args[-2:],["--cache",str(cache.resolve())]);Path(args[-3]).mkdir()
                    return subprocess.CompletedProcess(args,0,json.dumps({'verified_sources':250,'verified_packages':3,'original_downloaded':False}),'')
                return subprocess.CompletedProcess(args,0,'fixture result','')
            # Explicit mock of restore and qualifier processes; actual cache hash test is separate.
            with patch.object(b.guard,'BASELINE',hashlib.sha256(data).hexdigest()), patch.object(b.guard,'preflight',return_value={}), patch.object(b.guard.subprocess,'run',side_effect=child), patch.dict(os.environ,{'PYTHONPATH':'untrusted','ORICO_BASELINE':'untrusted','GITHUB_ACTIONS':'false','GITHUB_RUN_ID':''}):
                result=b.guard.run_full(factory,'fixture',data,cache)
            self.assertEqual(result.stdout,'fixture result');self.assertEqual(len(calls),2)
            self.assertEqual(result.historical_source_snapshot['verified_source_files'],86)
            self.assertFalse(result.historical_source_snapshot['execution_attested'])
            self.assertTrue(all(not path.exists() for path in paths))
            # Restore failure must prevent invoking the qualifier or returning a success report.
            with patch.object(b.guard,'BASELINE',hashlib.sha256(data).hexdigest()), patch.object(b.guard,'preflight',return_value={}), patch.object(b.guard.subprocess,'run',return_value=subprocess.CompletedProcess([],1,'','fixture failure')) as run, patch.dict(os.environ,{'GITHUB_ACTIONS':'false','GITHUB_RUN_ID':''}):
                with self.assertRaisesRegex(ValueError,'fixture failure'):b.guard.run_full(factory,'fixture',data,cache)
                self.assertEqual(run.call_count,1)

    def test_audit_export_hold_cli(self):
        cli=[sys.executable,'-B',str(b.HERE/'nas_build.py')]
        env={**os.environ,'GITHUB_ACTIONS':'false','GITHUB_RUN_ID':''}
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);dest=root/'forbidden';missing=root/'must-not-read'
            runs=[['pack',name,str(missing)] for name in b.PROFILES if name!='original-reference']
            runs += [['qualify-registered',name,str(missing),'--environment-root',str(missing)] for name in ('classic-exp05','hybrid-exp05','joint-exp05')]
            runs += [['nas-classic',str(missing)],['nas-hybrid',str(missing)]]
            for args in runs:
                run=subprocess.run([*cli,*args,'--experimental-output-dir',str(dest)],env=env,capture_output=True,text=True)
                self.assertNotEqual(run.returncode,0)
                self.assertIn('modified image export blocked pending formal F03/F05 review',run.stderr)
                self.assertFalse(dest.exists())

    def test_historical_success_cannot_lift_audit(self):
        image=b'synthetic historical report fixture'
        digest=b.p.legacy.sha(image)
        import historical_snapshot as h
        result=historical_fixture(digest)
        fake=subprocess.CompletedProcess([],0,json.dumps(result),'')
        with patch.object(b.guard,'run_full',return_value=fake):
            with self.assertRaisesRegex(ValueError,'source snapshot missing'):
                b.qualify('classic-exp05',b'fixture',Path('env'),image,{'gates':{'G2':'not-run'}})
            fake.historical_source_snapshot=h.summary()
            report,private=b.qualify('classic-exp05',b'fixture',Path('env'),image,{'gates':{'G2':'not-run'}})
        self.assertEqual(report['qualification_source_snapshot'],h.summary())
        self.assertTrue(report['historical_suite_completed'])
        self.assertIs(report['qualification_fresh_compile'],False)
        self.assertEqual(report['qualification_compile_attestation'],'not-attested-by-wrapper')
        self.assertEqual(report['packed_image_full_qualification'],'blocked-open-audit')
        self.assertEqual(report['gates']['G2'],'blocked')
        self.assertFalse(report['export_gate_passed'])
        self.assertEqual(b.p.legacy.sha(private),report['full_qualifier_report_sha256'])

    def test_baseline_snapshot(self):
        import hashlib,io,stat,warnings,zipfile
        raw=bytes((i%251 for i in range(0x80000)));digest=hashlib.sha256(raw).hexdigest()
        members={'backup/orico_spi_1.bin':raw,'backup/orico_spi_2.bin':raw,'orico_header.bin':raw[:512]}
        def archive(rows,extra=None):
            buf=io.BytesIO()
            with zipfile.ZipFile(buf,'w',compression=zipfile.ZIP_DEFLATED) as z:
                z.writestr('backup/',b'')
                for k,v in rows.items():z.writestr(k,v)
                if extra:
                    with warnings.catch_warnings():
                        warnings.simplefilter('ignore',UserWarning);z.writestr(*extra)
            return buf.getvalue()
        good=archive(members)
        for data,kind,matched in ((raw,'raw',False),(good,'zip',True)):
            got,record=b.inputs.decode_snapshot(data,digest)
            self.assertEqual(got,raw);self.assertEqual(record['input_kind'],kind)
            self.assertEqual(record['two_dump_and_header_match'],matched)
            self.assertEqual(record['input_file_sha256'],hashlib.sha256(data).hexdigest())
            self.assertFalse(record['physical_backup_confirmed'])
        badrows=[]
        for key in members:
            badrows.append({k:v for k,v in members.items() if k!=key})
        badrows += [{**members,'backup/orico_spi_2.bin':bytes(0x80000)},
                    {**members,'orico_header.bin':bytes(512)},
                    {**members,'unrelated.txt':b'no'},
                    {**members,'other/orico_spi_1.bin':raw},
                    {'../'+k if k.startswith('backup/') else k:v for k,v in members.items()}]
        symlink=zipfile.ZipInfo('link/orico_spi_1.bin');symlink.create_system=3;symlink.external_attr=(stat.S_IFLNK|0o777)<<16
        variants=[archive(rows) for rows in badrows]+[archive(members,('orico_header.bin',raw[:512])),
                   archive({k:v for k,v in members.items() if not k.endswith('spi_1.bin')},(symlink,raw)),
                   raw[:-1],bytes(0x80000),bytes(b.inputs.MAX_ARCHIVE+1)]
        for data in variants:
            with self.assertRaises((ValueError,zipfile.BadZipFile)):b.inputs.decode_snapshot(data,digest)
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'input.zip';path.write_bytes(good)
            saved=b.inputs.read_snapshot(path);path.write_bytes(raw)
            got,record=b.inputs.decode_snapshot(saved,digest)
            self.assertTrue(record['two_dump_and_header_match']);self.assertEqual(got,raw)
            self.assertFalse(b.inputs.load(path,digest)[1]['two_dump_and_header_match'])
            path.write_bytes(bytes(b.inputs.MAX_ARCHIVE+1))
            with self.assertRaises(ValueError):b.inputs.read_snapshot(path)

    def test_qualifier_receives_immutable_snapshot(self):
        raw=bytes(0x80000);image=b'fixture';report={'gates':{'G2':'blocked'}}
        with patch.object(b.guard,'run_full',return_value=subprocess.CompletedProcess([],1,'','fixture failure')) as child:
            with self.assertRaisesRegex(ValueError,'fixture failure'):
                b.qualify('classic-exp05',raw,Path('cache'),image,report)
        self.assertIs(child.call_args.args[2],raw)

    def test_exact_packed_evidence_binding(self):
        c=b.catalog();rows=c['profiles']
        actual=b.evidence.load(rows)
        self.assertEqual(len(actual),10)
        for name,e in actual.items():
            self.assertEqual(e['profile_sha256'],rows[name]['sha256'])
            self.assertEqual(e['finite_changed_overlap'],0)
            self.assertEqual(e['synthetic_changed_overlap'],2 if name in ('classic-e1','classic-e2') else 0)
            self.assertFalse(e['executed_this_invocation'])
            self.assertFalse(e['all_path_code_data_proven'])
            self.assertFalse(e['W1_nested_new_targets_included'])
            self.assertFalse(e['placement_approved'])
            report={'sha256':rows[name]['sha256'],'changed_bytes':rows[name]['changed_bytes']}
            b.evidence.attach(report,e);self.assertEqual(report['code_data_evidence'],e)
            report['sha256']='0'*64
            with self.assertRaises(ValueError):b.evidence.attach(report,e)
        bad=copy.deepcopy(rows);bad['classic-e2']['changed_bytes']+=1
        with self.assertRaisesRegex(ValueError,'profile identity mismatch'):b.evidence.load(bad)
        bad=copy.deepcopy(rows);del bad['classic-e2']
        with self.assertRaisesRegex(ValueError,'profile inventory mismatch'):b.evidence.load(bad)
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'evidence.json'
            with self.assertRaisesRegex(ValueError,'missing'):b.evidence.load(rows,path)
            data=(b.evidence.ROOT/b.evidence.REL).read_bytes()
            path.write_bytes(data+b'\n')
            with self.assertRaisesRegex(ValueError,'evidence mismatch'):b.evidence.load(rows,path)
            path.write_bytes(data)
            self.assertEqual(b.evidence.load(rows,path),actual)


@unittest.skipUnless(BASELINE,'owner-local original unavailable')
class RealProfiles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw, cls.input = b.load_input(Path(BASELINE))

    def test_exact_five_profiles(self):
        for name,(_,_,digest,count) in b.p.PROFILES.items():
            with self.subTest(name=name):
                image,r=b.build(self.raw,name)
                self.assertEqual(b.p.legacy.sha(image),digest);self.assertEqual(r['changed_bytes'],count)
                self.assertEqual(r['gates']['G1'],'pass-offline');self.assertEqual(r['gates']['G2'],'blocked' if r['formal_blockers'] else 'not-run')
                self.assertFalse(r['release_approved']);self.assertFalse(r['fresh_compilation_proven'])
                if not count:self.assertEqual(image,self.raw)

    @unittest.skipUnless(W05,'pinned W05 manifests unavailable')
    def test_exact_five_w05_profiles(self):
        for name,(_,blob,digest,count) in b.W05.items():
            with self.subTest(name=name):
                image,r=b.build(self.raw,name,Path(W05))
                self.assertEqual(b.p.legacy.sha(image),digest);self.assertEqual(r['changed_bytes'],count)
                self.assertEqual(r['manifest_blob'],blob);self.assertFalse(r['image_exported'])
        with self.assertRaises(ValueError):b.build(self.raw,'classic-e2',Path(W05),Path('unused'))

    def test_actual_reference_output_verify_and_corruption(self):
        cli=[sys.executable,'-B',str(b.HERE/'nas_build.py')]
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);dest=root/'owner reference with spaces'
            result=subprocess.run([*cli,'pack','original-reference',BASELINE,'--experimental-output-dir',str(dest)],capture_output=True,text=True,check=True)
            report=json.loads(result.stdout);candidate=dest/'ORIGINAL_REFERENCE.bin'
            self.assertTrue(report['image_exported']);self.assertEqual(candidate.read_bytes(),self.raw)
            result=subprocess.run([*cli,'verify-image','original-reference',BASELINE,str(candidate)],capture_output=True,text=True,check=True)
            self.assertTrue(json.loads(result.stdout)['verification']['exact_profile_match'])
            bad=root/'bad.bin';v=bytearray(self.raw);v[0x41000]^=1;bad.write_bytes(v)
            with self.assertRaises(ValueError):b.verify_image(bad,self.raw)
            with self.assertRaises(ValueError):b.load_input(bad)
            self.assertEqual(b.p.legacy.load(Path(BASELINE)),self.raw)

    def test_actual_external_bundle_and_invalid_combinations(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'module.json';path.write_text(json.dumps(b.p.recovered_bundle()))
            image,r=b.build(self.raw,'joint-exp05',bundle_path=path)
            self.assertEqual(r['bundle_origin'],'external-verified-bytes');self.assertFalse(r['ci_attestation_verified'])
            with self.assertRaises(ValueError):b.build(image,'joint-exp05',bundle_path=path)
            with self.assertRaises(ValueError):b.build(self.raw,'original-reference',bundle_path=path)
            with self.assertRaises(ValueError):b.build(self.raw,'joint-exp05',directory=Path(d))

    @unittest.skipUnless(PHASE16,'Phase16 unavailable')
    def test_actual_joint_diag(self):
        image,r=b.build(self.raw,'joint-exp05')
        result=b.p.joint_diag(self.raw,image,Path(PHASE16))
        self.assertEqual(result['candidate_cases'],2560)
        self.assertEqual(result['results']['synthetic_stale_larger']['accepted_beyond_observed'],16)
        self.assertFalse(result['capacity_freshness_proven'])


if __name__=='__main__':unittest.main()
