#!/usr/bin/env python3
"""W05: actual packed stock/R1/E2 bounded recovery; not deployment proof."""
import argparse, copy, json, subprocess, sys, tempfile
from pathlib import Path
import qualify_descriptor_fault_abi15 as base

HERE=Path(__file__).resolve().parent
CORE={"cpu.c":"2e889be8ac81c5e39ccd64c0419969c8df880c6d","cpu.h":"4bd4e7bcd6e033c8ea8e174bd6c8dc0fc1cea169","w1_cpu.h":"6531553378c6b952ba20e4a86b016140fcd49eb8"}
SOURCES={"test_recovery_scope_abi15.c":"37fe33ba83c5683333bc72a59fddbbb91fa9ece8","test_rw_completion_abi15.c":"61a6e5bf9cb156a8cca02de3988cacc5e0fd6d27","classic-exp02-power-page-r1.json":"df0fcfcc26f2d0548179480d0917d3a9d80b928f","classic-exp02-r1-error-latch.json":"48c8aece28d0d0adc36215d9d68e8240009ce70c"}
ZIP="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
E2="50ea61e565d2e8254dd19248fcd10e4d38a24051a568a2ca826529add0211ee3"
EXPECTED=dict(scope_pairs=192,group_stack_replaced=56,selected_stack_replaced=48,invalid_or_empty=88,rw_pairs=64,rw_idle=32,rw_group=16,rw_selected=16,producer_pairs=32,stop_producer_pairs=64,owner_mismatch_pairs=32,owner_matched_pairs=32,strict_uart_cases=8,strict_e8_traps=336,uart_tx=560,uart_wait_steps=4480,instructions=218560)
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument("baseline",type=Path);p.add_argument("--builder-root",type=Path,required=True);p.add_argument("--core",type=Path,required=True);p.add_argument("--cc",default="gcc");a=p.parse_args()
 root=a.builder_root.resolve();core=a.core.resolve()
 base.verify(root,base.PINS);base.verify(core,CORE);base.verify(HERE,SOURCES)
 sys.path.insert(0,str(root/"patches"));import builder,builder_v2
 h=base.sha(a.baseline.read_bytes());base.req(h==ZIP,"ZIP");old=builder.load(a.baseline);base.req(base.sha(old)==base.BASELINE,"baseline")
 m1=builder.strict_json(HERE/"classic-exp02-power-page-r1.json");m2=builder.strict_json(HERE/"classic-exp02-r1-error-latch.json")
 def pack(m):
  img,rep=builder_v2.build(old,m)
  base.req(builder_v2.build(old,m)==(img,rep) and rep["configuration_preserved"] and rep["outside_allowed_ranges_unchanged"] and not rep["release_approved"] and not rep["hardware_validated"],"pack")
  base.req(builder_v2.verify(img)[1]==builder_v2.verify(old)[1],"W1")
  return img,rep
 r1,rep1=pack(m1);e2,rep2=pack(m2)
 base.req(base.sha(r1)==base.R1 and rep1["changed_bytes"]==44 and base.sha(e2)==E2 and rep2["changed_bytes"]==90,"exact candidates")
 opts={"preexec_fn":base.no_core} if sys.platform!="win32" else {}
 results={};rejected=[]
 with tempfile.TemporaryDirectory(prefix="w05-scope-") as d:
  t=Path(d);o=t/"stock.bin";r=t/"r1.bin";e=t/"e2.bin";exe=t/"scope"
  for f,img in [(o,old),(r,r1),(e,e2)]:f.write_bytes(img)
  subprocess.run([a.cc,"-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",str(core),str(core/"cpu.c"),str(HERE/"test_recovery_scope_abi15.c"),"-o",str(exe)],check=True)
  for label,args,expected in [("stock_r1",[o,r],EXPECTED),("r1_e2",[r,e,"latch"],dict(EXPECTED,instructions=218816))]:
   cmd=[str(exe),*map(str,args)];first=subprocess.check_output(cmd,text=True,**opts);second=subprocess.check_output(cmd,text=True,**opts)
   base.req(first==second and json.loads(first)==expected,label);results[label]=json.loads(first)
  # Deliberately broken CRC-valid images, never candidates.
  for name,offset,expected,replacement in [("clear_count_wrong","0xD695","e4","04"),("scope_branch_inverted","0xB192","60","70"),("pop_branch_inverted","0xD885","60","70"),("completion_index_shift","0xC334","9e","9f")]:
   m=copy.deepcopy(m2);m["id"]="negative-"+name;m["edits"].append(dict(finding="F08",window="W2",bank="both",offset=offset,expected=expected,replacement=replacement))
   img,_=pack(m);f=t/"negative.bin";f.write_bytes(img)
   res=subprocess.run([str(exe),str(r),str(f),"latch"],capture_output=True,text=True,**opts)
   base.req(res.returncode!=0 and ("Assertion" in res.stderr or "trap " in res.stderr),name+" escaped");rejected.append(name);f.unlink()
 base.req(base.sha(a.baseline.read_bytes())==h,"input changed")
 print(json.dumps(dict(baseline_sha256=base.BASELINE,zip_sha256=h,r1_sha256=base.R1,e2_sha256=E2,emulator_pin="fdb452a5a13a5bee858aa762e7b03b9e79056524",builder_pin="b216c487bacf16ff210628dc8c9d330964755ab9",results=results,repeat_identical=True,negative_controls_rejected=rejected,hardware_validated=False,release_approved=False,new_firmware_edits=0),indent=2,sort_keys=True))
if __name__=="__main__":main()
