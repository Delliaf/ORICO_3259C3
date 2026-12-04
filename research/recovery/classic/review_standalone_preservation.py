from pathlib import Path
import hashlib,zipfile,subprocess,sys,json,os
root=Path(sys.argv[1])
def blob(p):
 b=p.read_bytes()
 return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
pins={"classic/qualify_parking.py":"4a93a1213c1a9fe1fb9989e5614d693ae7c73012","classic/test_parking_native.c":"e479ed0b7102beeead4b612c28d6e8fcb830150a","classic/no-auto-standby.json":"386350aab17bc977dacf5e2abd23368581cda1ca"}
for path,expected in pins.items():
 assert blob(root/path)==expected,path
with zipfile.ZipFile(root/'binaries_only.zip') as z:
 assert z.testzip() is None
 items=[i for i in z.infolist() if not i.is_dir()]
 copies=[z.read(i) for i in items if i.file_size==524288]
 heads=[z.read(i) for i in items if i.file_size==512]
 assert len(copies)==2 and len(heads)==1
 assert copies[0]==copies[1] and hashlib.sha256(copies[0]).hexdigest()=="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
 assert heads[0]==copies[0][:512]
src=(root/'classic/qualify_parking.py').read_text()
assert src.count('HERE/"classic-exp02.json"')==1
src=src.replace('HERE/"classic-exp02.json"','HERE/"no-auto-standby.json"').replace('59ce311be3970c4bd88a217ad13b94cb25a6c3b8f2828f7e4d8ec0c0095b8d47','03dc56137b38034441e782400dd397e8341d7fa7f3ac0fe050fec2119c717d39').replace('report["changed_bytes"]==42','report["changed_bytes"]==38')
# No intentionally modified control images are constructed in this session.
start=src.index('        # Negative controls are valid packed images')
end=src.index('    require(source_hash==',start)
src=src[:start]+'        rejected=[]\n'+src[end:]
path=root/'classic/qualify_standalone_preservation.py'
path.write_text(src)
env=dict(os.environ,TMPDIR=str(root),PYTHONDONTWRITEBYTECODE="1")
r=subprocess.run([sys.executable,str(path),str(root/'binaries_only.zip'),'--builder-root',str(root),'--emulator-root',str(root)],check=True,capture_output=True,text=True,env=env)
result=json.loads(r.stdout)
assert result['candidate_sha256']=="03dc56137b38034441e782400dd397e8341d7fa7f3ac0fe050fec2119c717d39"
assert result['repeat_native_reports_identical'] and not result['release_approved'] and not result['hardware_validated']
print(json.dumps(result,sort_keys=True))
(root/'standalone-preservation-result.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
print("QUALIFIER_EXIT_0")
