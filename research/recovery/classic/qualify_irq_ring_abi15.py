#!/usr/bin/env python3
"""Targeted W05 original IRQ/SET_CONFIGURATION and F69D ring replay, ABI15."""
import argparse,copy,hashlib,json,sys,tempfile,subprocess
from pathlib import Path
import qualify_suspend_reset_abi14 as base
HERE=Path(__file__).resolve().parent
CORE={"cpu.c":"869e3277aa83a5784eafd71ac6482cec049865c9","cpu.h":"7b5c698ab8d9ae2db1d7fd9789f89308b749de8a","w1_cpu.h":"6531553378c6b952ba20e4a86b016140fcd49eb8"}
EXPECTED={
"irq":{"config_producer_pairs":32,"config_sets_held_pairs":16,"config_blocks_held_pairs":16,"irq_foreground_pairs":32,"gated_out_pairs":8,"irq_sets_held_pairs":24,"strict_e8_pairs":24,"post_e8_chain_pairs":32,"irq_clear_then_reset_pairs":16,"held_retains_queue_pairs":16,"instructions_both":41496},
"ring":{"ring_cases":24,"scheduler_turns":408,"zero_wait_turns":288,"explicit_f69d_observations":56,"refresh_cases":8,"reset_entries":8,"instructions":16712}}
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("baseline",type=Path);p.add_argument("--builder-root",type=Path,required=True);p.add_argument("--emulator-core",type=Path,required=True);p.add_argument("--cc",default="gcc");a=p.parse_args()
 patches=a.builder_root.resolve()/"patches";core=a.emulator_core.resolve()
 base.verify(patches,base.PACKER);base.verify(core,CORE);base.verify(HERE,base.SOURCES)
 sys.path.insert(0,str(patches));import builder,builder_v2
 h=base.sha(a.baseline.read_bytes());old=builder.load(a.baseline);base.req(base.sha(old)==base.BASELINE,"baseline")
 manifest=builder.strict_json(HERE/"classic-exp02-power-page-r1.json");r1,report=builder_v2.build(old,manifest)
 base.req(base.sha(r1)==base.R1 and report["changed_bytes"]==44 and report["configuration_preserved"] and report["outside_allowed_ranges_unchanged"] and not report["release_approved"],"R1")
 _,w=builder_v2.verify(old);base.req(builder_v2.verify(r1)[1]==w,"W1 changed")
 results={};rejected=[]
 with tempfile.TemporaryDirectory(prefix="w05-irq-ring-") as directory:
  t=Path(directory);o=t/"old.bin";r=t/"r1.bin";w0=t/"w10.bin";o.write_bytes(old);r.write_bytes(r1);w0.write_bytes(w[0])
  opts={"preexec_fn":base.no_core} if sys.platform!="win32" else {}
  for name,src,args in [("irq","test_irq_suspend_abi15.c",[o,r]),("ring","test_f69d_ring_abi15.c",[w0])]:
   exe=t/name
   subprocess.run([a.cc,"-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",str(core),str(core/"cpu.c"),str(HERE/src),"-o",str(exe)],check=True)
   cmd=[str(exe),*map(str,args)];first=subprocess.check_output(cmd,text=True,**opts);second=subprocess.check_output(cmd,text=True,**opts)
   base.req(first==second and json.loads(first)==EXPECTED[name],name+" summary");results[name]=json.loads(first)
  for name,offset,expected,replacement in [("config_value","0xA4D3","01","00"),("irq_set","0x97C5","D2","C2"),("irq_clear","0x6F0D","C2","D2"),("foreground_gate","0x6A93","30","20")]:
   m=copy.deepcopy(manifest);m["id"]="negative-"+name;m["edits"].append({"finding":"F07","window":"W2","bank":"both","offset":offset,"expected":expected,"replacement":replacement})
   img,rep=builder_v2.build(old,m);base.req(rep["configuration_preserved"] and not rep["release_approved"],"negative build")
   f=t/"negative.bin";f.write_bytes(img);res=subprocess.run([str(t/"irq"),str(o),str(f)],capture_output=True,text=True,**opts)
   base.req(res.returncode!=0 and ("Assertion" in res.stderr or "unexpected trap" in res.stderr),"negative escaped "+name);rejected.append(name);f.unlink()
  for name,offset,expected,replacement in [("ac0f_gate",0xac13,0x60,0x70),("a0fb_gate",0xa0ff,0x60,0x70),("refresh_gate",0x7e5e,0x60,0x70)]:
   img=bytearray(w[0]);base.req(img[offset]==expected,"W1 precondition");img[offset]=replacement
   f=t/"negative-w1.bin";f.write_bytes(img);res=subprocess.run([str(t/"ring"),str(f)],capture_output=True,text=True,**opts)
   base.req(res.returncode!=0 and ("Assertion" in res.stderr or "trap " in res.stderr),"negative escaped "+name);rejected.append(name);f.unlink()
 base.req(base.sha(a.baseline.read_bytes())==h,"input changed")
 print(json.dumps({"emulator_pin":"9a2e11989e153f89d28786cb4c50614d361ae97a","builder_pin":"e735fda3c852d148d35bf0e31c448bc1adb5b891","baseline_sha256":base.BASELINE,"r1_sha256":base.R1,"results":results,"repeat_identical":True,"negative_controls_rejected":rejected,"new_firmware_edits":0,"hardware_validated":False,"physical_park_proven":False,"release_approved":False},indent=2,sort_keys=True))
if __name__=="__main__":main()
