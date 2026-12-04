#!/usr/bin/env python3
"""W05 owner-local native ingress and error-slot qualification; no release."""
import argparse,copy,json,sys,tempfile,subprocess
from pathlib import Path
import qualify_descriptor_fault_abi15 as base
HERE=Path(__file__).resolve().parent
E2="50ea61e565d2e8254dd19248fcd10e4d38a24051a568a2ca826529add0211ee3"
SOURCES={"test_rw_completion_abi15.c":"61a6e5bf9cb156a8cca02de3988cacc5e0fd6d27","classic-exp02-r1-error-latch.json":"48c8aece28d0d0adc36215d9d68e8240009ce70c","classic-exp02-power-page-r1.json":"df0fcfcc26f2d0548179480d0917d3a9d80b928f"}
EXPECTED={"ingress_pairs":128,"stale_slot_cleared_pairs":64,"strict_e8_pairs":128,"inconsistent_local_pairs":64,"stock_good_with_sense_pairs":16,"e2_check_without_sense_pairs":16,"e2_stale_slot_overwrite_pairs":16,"out_of_range_context_pairs":16,"counted_instructions_both":489048}
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("baseline",type=Path);p.add_argument("--builder-root",type=Path,required=True);p.add_argument("--emulator-root",type=Path,required=True);p.add_argument("--cc",default="gcc");a=p.parse_args()
 root=a.builder_root.resolve();core=a.emulator_root.resolve()/"emulator/core"
 base.verify(root,base.PINS);base.verify(core,base.CORE);base.verify(HERE,SOURCES)
 sys.path.insert(0,str(root/"patches"));import builder,builder_v2
 h=base.sha(a.baseline.read_bytes());old=builder.load(a.baseline);base.req(base.sha(old)==base.BASELINE,"baseline")
 m1=builder.strict_json(HERE/"classic-exp02-power-page-r1.json");m2=builder.strict_json(HERE/"classic-exp02-r1-error-latch.json")
 images=[]
 for m,expected,n in [(m1,base.R1,44),(m2,E2,90)]:
  img,rep=builder_v2.build(old,m)
  base.req(base.sha(img)==expected and rep["changed_bytes"]==n and rep["configuration_preserved"] and rep["outside_allowed_ranges_unchanged"] and not rep["release_approved"] and not rep["hardware_validated"],"build")
  base.req(builder_v2.verify(img)[1]==builder_v2.verify(old)[1],"W1")
  images.append(img)
 rejected=[]
 with tempfile.TemporaryDirectory(prefix="w05-owner-ingress-") as directory:
  t=Path(directory);r=t/"r1.bin";c=t/"e2.bin";exe=t/"owner"
  r.write_bytes(images[0]);c.write_bytes(images[1])
  opts={"preexec_fn":base.no_core} if sys.platform!="win32" else {}
  subprocess.run([a.cc,"-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",str(core),str(core/"cpu.c"),str(HERE/"test_error_owner_ingress_abi15.c"),"-o",str(exe)],check=True)
  cmd=[str(exe),str(r),str(c)]
  first=subprocess.check_output(cmd,text=True,**opts);second=subprocess.check_output(cmd,text=True,**opts)
  base.req(first==second and json.loads(first)==EXPECTED,"summary")
  for name,offset,expected,replacement in [("retain_flag_at_ingress","0xC085","e4","04"),("skip_slot_clear","0xD16D","70","80"),("wrong_lane","0x55DD","40","41"),("disable_context_guard","0xCCB1","50","80")]:
   bad=copy.deepcopy(m2);bad["id"]="negative-"+name
   bad["edits"].append(dict(finding="F08",window="W2",bank="both",offset=offset,expected=expected,replacement=replacement))
   img,rep=builder_v2.build(old,bad)
   base.req(rep["configuration_preserved"] and not rep["release_approved"],"negative build")
   f=t/"negative.bin";f.write_bytes(img)
   res=subprocess.run([str(exe),str(r),str(f)],capture_output=True,text=True,**opts)
   base.req(res.returncode!=0 and ("Assertion" in res.stderr or "trap " in res.stderr),"negative escaped "+name+" "+res.stderr[:300]);rejected.append(name);f.unlink()
 base.req(base.sha(a.baseline.read_bytes())==h,"input changed")
 print(json.dumps({"baseline_sha256":base.BASELINE,"r1_sha256":base.R1,"e2_sha256":E2,"emulator_pin":"3f9584fa8356ab3024f0287089d49bb3c00d7a17","packer_pin":"f00db7d7b5f867e643b2862644b45535073d898e","results":json.loads(first),"negative_controls_rejected":rejected,"repeat_identical":True,"hardware_validated":False,"release_approved":False},indent=2,sort_keys=True))
if __name__=="__main__":main()
