#!/usr/bin/env python3
"""W05 bounded abort response ownership replay; no new firmware candidate."""
import argparse,copy,hashlib,json,sys,tempfile,subprocess
from pathlib import Path
HERE=Path(__file__).resolve().parent
PINS={"patches/builder.py":"59f5ece201417b64e4ed181304eb1e9fff249def","patches/builder_v2.py":"abb340ea567dbd5ed0c45f7fca2dd67ed900d729","patches/window1_codec.py":"b5acec43035105cb99af4f02c80df14c85ee09f3"}
CORE={"cpu.c":"869e3277aa83a5784eafd71ac6482cec049865c9","cpu.h":"7b5c698ab8d9ae2db1d7fd9789f89308b749de8a","w1_cpu.h":"6531553378c6b952ba20e4a86b016140fcd49eb8"}
SOURCES={"test_reset_events_abi9.c":"da688f1fd37f753bec7e51a6da60ab08d842d3ba","classic-exp02-power-page-r1.json":"df0fcfcc26f2d0548179480d0917d3a9d80b928f"}
EXPECTED={"single_abort_prefix_pairs":192,"matching_context_pairs":96,"different_context_pairs":96,"scan_first_response_pairs":32,"separate_post_response_pairs":96,"busy_gate_pairs":16,"scan_tail_pairs":8,"instructions_both":231184}
BASELINE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
R1="015f006652e1de8135850acb1113c5889b7ae01477aabd80386ffa0decab7491"
def req(ok,msg):
 if not ok: raise ValueError(msg)
def verify(root,items):
 for name,h in items.items():
  b=(root/name).read_bytes();req(hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==h,name+" source mismatch")
def sha(b):return hashlib.sha256(b).hexdigest()
def no_core():
 import resource
 resource.setrlimit(resource.RLIMIT_CORE,(0,0))
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("baseline",type=Path);p.add_argument("--builder-root",type=Path,required=True);p.add_argument("--emulator-root",type=Path,required=True);p.add_argument("--cc",default="gcc");a=p.parse_args()
 root=a.builder_root.resolve();core=a.emulator_root.resolve()/"emulator/core"
 verify(root,PINS);verify(core,CORE);verify(HERE,SOURCES)
 sys.path.insert(0,str(root/"patches"));import builder,builder_v2
 h=sha(a.baseline.read_bytes());old=builder.load(a.baseline);req(sha(old)==BASELINE,"baseline")
 manifest=builder.strict_json(HERE/"classic-exp02-power-page-r1.json");r1,report=builder_v2.build(old,manifest)
 req(sha(r1)==R1 and report["changed_bytes"]==44 and report["configuration_preserved"] and report["outside_allowed_ranges_unchanged"] and not report["release_approved"],"R1")
 req(builder_v2.verify(r1)[1]==builder_v2.verify(old)[1],"W1")
 rejected=[]
 with tempfile.TemporaryDirectory(prefix="w05-abort-owner-") as directory:
  t=Path(directory);o=t/"old.bin";r=t/"r1.bin";o.write_bytes(old);r.write_bytes(r1);exe=t/"abort"
  opts={"preexec_fn":no_core} if sys.platform!="win32" else {}
  subprocess.run([a.cc,"-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",str(core),str(core/"cpu.c"),str(HERE/"test_abort_owner_abi15.c"),"-o",str(exe)],check=True)
  cmd=[str(exe),str(o),str(r)];first=subprocess.check_output(cmd,text=True,**opts);second=subprocess.check_output(cmd,text=True,**opts)
  req(first==second and json.loads(first)==EXPECTED,"summary")
  for name,offset,expected,replacement in [("response_context","0x5635","40","41"),("clear_context","0xD85F","40","41"),("descriptor_release","0x9A9C","ff","00"),("scan_phase","0x9F66","02","01"),("response_code","0x9A7E","70","00"),("global_selector","0xB19A","e4","04"),("busy_gate","0xDD7C","20","30"),("scan_clear_mask","0x9F89","f1","ff")]:
   m=copy.deepcopy(manifest);m["id"]="negative-"+name;m["edits"].append({"finding":"F08","window":"W2","bank":"both","offset":offset,"expected":expected,"replacement":replacement})
   img,rep=builder_v2.build(old,m);req(rep["configuration_preserved"] and not rep["release_approved"],"negative build")
   f=t/"negative.bin";f.write_bytes(img);res=subprocess.run([str(exe),str(o),str(f)],capture_output=True,text=True,**opts)
   req(res.returncode!=0 and ("Assertion" in res.stderr or "unexpected trap" in res.stderr),"negative escaped "+name+" rc="+str(res.returncode)+" stderr="+res.stderr[:500]);rejected.append(name);f.unlink()
 req(sha(a.baseline.read_bytes())==h,"input changed")
 print(json.dumps({"emulator_pin":"9a2e11989e153f89d28786cb4c50614d361ae97a","builder_pin":"8c980dbede547b9edfe413675d2d1d0435f0a213","baseline_sha256":BASELINE,"r1_sha256":R1,"results":json.loads(first),"repeat_identical":True,"negative_controls_rejected":rejected,"new_firmware_edits":0,"hardware_validated":False,"release_approved":False},indent=2,sort_keys=True))
if __name__=="__main__":main()
