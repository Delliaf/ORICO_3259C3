#!/usr/bin/env python3
"""Offline W05 local READ/WRITE error-fallback experiment; not release approval."""
import argparse,copy,hashlib,json,sys,tempfile,subprocess
from pathlib import Path
import qualify_descriptor_fault_abi15 as base
HERE=Path(__file__).resolve().parent
EXPECTED_BASE={"response_pairs":9216,"local_good":2688,"local_check_condition":5760,"recovery_good":2304,"changed_status_good":1536,"active_recovery_good":1152,"blocked_response_pairs":768,"wait_link_pairs":16,"b974_return_pairs":8,"b974_stall_pairs":8,"fixed_local_good_pairs":0,"prior_error_overrides":0,"candidate_good":2688,"candidate_check_condition":5760,"candidate_recovery_good":2304,"counted_instructions_both":18678480}
EXPECTED_NEW=dict(EXPECTED_BASE,fixed_local_good_pairs=2304,prior_error_overrides=2304,candidate_good=384,candidate_check_condition=8064,candidate_recovery_good=0,counted_instructions_both=20889488)
CANDIDATE="ad888728b9c9a82fc9f1be73b992107f18f84c2c0fbf96b48ce41d1dd65e7801"
LATCH="50ea61e565d2e8254dd19248fcd10e4d38a24051a568a2ca826529add0211ee3"
EXPECTED_LATCH=dict(EXPECTED_NEW,prior_error_overrides=0,counted_instructions_both=20878080)
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("baseline",type=Path);p.add_argument("--builder-root",type=Path,required=True);p.add_argument("--emulator-root",type=Path,required=True);p.add_argument("--cc",default="gcc");a=p.parse_args()
 root=a.builder_root.resolve();core=a.emulator_root.resolve()/"emulator/core"
 base.verify(root,base.PINS);base.verify(core,base.CORE);base.verify(HERE,base.SOURCES)
 sys.path.insert(0,str(root/"patches"));import builder,builder_v2
 h=base.sha(a.baseline.read_bytes());old=builder.load(a.baseline);base.req(base.sha(old)==base.BASELINE,"baseline")
 m1=builder.strict_json(HERE/"classic-exp02-power-page-r1.json");m2=builder.strict_json(HERE/"classic-exp02-r1-error-fallback.json")
 m3=builder.strict_json(HERE/"classic-exp02-r1-error-latch.json")
 base.req(m3["edits"][:-1]==m1["edits"] and len(m3["edits"])==len(m1["edits"])+1,"latch manifest scope")
 base.req(m2["edits"][:-1]==m1["edits"] and len(m2["edits"])==len(m1["edits"])+1,"manifest scope")
 results={};images=[]
 for m,expected,n in [(m1,base.R1,44),(m2,CANDIDATE,84),(m3,LATCH,90)]:
  img,rep=builder_v2.build(old,m)
  base.req(builder_v2.build(old,m)==(img,rep) and base.sha(img)==expected and rep["changed_bytes"]==n and rep["configuration_preserved"] and rep["outside_allowed_ranges_unchanged"] and not rep["release_approved"] and not rep["hardware_validated"],"image qualification")
  base.req(builder_v2.verify(img)[1]==builder_v2.verify(old)[1],"W1 changed")
  images.append(img)
 rejected=[]
 with tempfile.TemporaryDirectory(prefix="w05-rw-completion-") as directory:
  t=Path(directory);o=t/"old.bin";r=t/"r1.bin";c=t/"candidate.bin";l=t/"latch.bin";exe=t/"rw"
  for f,data in zip((o,r,c,l),(old,*images)):f.write_bytes(data)
  opts={"preexec_fn":base.no_core} if sys.platform!="win32" else {}
  subprocess.run([a.cc,"-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",str(core),str(core/"cpu.c"),str(HERE/"test_rw_completion_abi15.c"),"-o",str(exe)],check=True)
  for name,cmd,expected in [("reference",[str(exe),str(o),str(r)],EXPECTED_BASE),("candidate",[str(exe),str(r),str(c),"experimental"],EXPECTED_NEW),("latch",[str(exe),str(r),str(l),"latch"],EXPECTED_LATCH)]:
   first=subprocess.check_output(cmd,text=True,**opts);second=subprocess.check_output(cmd,text=True,**opts)
   base.req(first==second and json.loads(first)==expected,name+" summary");results[name]=json.loads(first)
  # Mutants are packed against the original with correct CRCs and never exported.
  for name,offset,expected,replacement in [("mask_includes_ready",0xac11,"a1","e1"),("invert_guard",0xac12,"60","70"),("skip_fallback",0xac13,"cc","03"),("omit_pulse",0xabff,"12ddef","000000")]:
   bad=copy.deepcopy(m2);bad["id"]="negative-"+name;edit=bad["edits"][-1]
   data=bytearray.fromhex(edit["replacement"]);idx=offset-int(edit["offset"],16);before=bytes.fromhex(expected);after=bytes.fromhex(replacement)
   base.req(data[idx:idx+len(before)]==before,"negative precondition");data[idx:idx+len(before)]=after;edit["replacement"]=data.hex()
   img,rep=builder_v2.build(old,bad);base.req(rep["configuration_preserved"] and not rep["release_approved"],"negative build")
   f=t/"negative.bin";f.write_bytes(img);res=subprocess.run([str(exe),str(r),str(f),"experimental"],capture_output=True,text=True,**opts)
   base.req(res.returncode!=0 and ("Assertion" in res.stderr or "trap " in res.stderr),"negative escaped "+name);rejected.append(name);f.unlink()
  for name,offset,expected,replacement in [("latch_invert_guard",0xac14,"60","70"),("latch_skip_fallback",0xac15,"ca","01"),("latch_omit_pulse",0xabff,"12ddef","000000"),("latch_wrong_flag",0xac13,"42","40")]:
   bad=copy.deepcopy(m3);bad["id"]="negative-"+name;edit=bad["edits"][-1]
   data=bytearray.fromhex(edit["replacement"]);idx=offset-int(edit["offset"],16);before=bytes.fromhex(expected);after=bytes.fromhex(replacement)
   base.req(data[idx:idx+len(before)]==before,"negative precondition");data[idx:idx+len(before)]=after;edit["replacement"]=data.hex()
   img,rep=builder_v2.build(old,bad);base.req(rep["configuration_preserved"] and not rep["release_approved"],"negative build")
   f=t/"negative.bin";f.write_bytes(img);res=subprocess.run([str(exe),str(r),str(f),"latch"],capture_output=True,text=True,**opts)
   base.req(res.returncode!=0 and ("Assertion" in res.stderr or "trap " in res.stderr),"negative escaped "+name);rejected.append(name);f.unlink()
 base.req(base.sha(a.baseline.read_bytes())==h,"input changed")
 print(json.dumps({"emulator_pin":"8bf12e77e56c54e555493c44c829572a8b6bd422","builder_pin":"f00db7d7b5f867e643b2862644b45535073d898e","baseline_sha256":base.BASELINE,"r1_sha256":base.R1,"candidate_sha256":CANDIDATE,"latch_sha256":LATCH,"results":results,"repeat_identical":True,"negative_controls_rejected":rejected,"prior_error_policy_unresolved":True,"latch_preserves_consistent_prior_error":True,"hardware_validated":False,"release_approved":False},indent=2,sort_keys=True))
if __name__=="__main__":main()
