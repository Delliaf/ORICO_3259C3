#!/usr/bin/env python3
"""W05 R2 fixed power policy: existing packer, strict native positive/negative checks."""
import argparse
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import qualify_power_page_r1 as prev

HERE=Path(__file__).resolve().parent
PIN="cb7bab712ab8d417c03e152bc8d91f47b4be0707"
CORE={"cpu.c":"3f72e6a3f99d428dc077ab2c4ee156ab568dcf0a",
      "cpu.h":"3b17256d75be7c9d72193c666b9a9514af5c088a",
      "w1_cpu.h":"6531553378c6b952ba20e4a86b016140fcd49eb8"}
R2="b7848fadc4d1620a6ff61d0ad816d602d3cd7c078b6b996825b4a5b0c9b59dcf"
EXTRA=[{"finding":"F07","window":"W2","bank":"both","offset":o,"expected":a,"replacement":b}
       for o,a,b in [("0x0A9F","540e","540f"),("0x3E3B","7401","7400"),("0x3E63","5401","5400")]]
EXPECTED=dict(prev.EXPECTED)
EXPECTED["power"]={"triples":147456,"standard_page_pairs":98304,"standard_flag_corrected":73728,
                   "other_modes":49152,"instructions":167362560}
EXPECTED["select"]={"pairs":245760,"unchanged_invalid":238080,"unchanged_accepted":3840,
                    "new_enable_rejections":3840,"instructions":39425280}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline",type=Path)
    p.add_argument("--builder-root",type=Path,required=True)
    p.add_argument("--emulator-root",type=Path,required=True)
    p.add_argument("--cc",default="gcc")
    a=p.parse_args()
    patches=a.builder_root.resolve()/"patches";core=a.emulator_root.resolve()/"emulator/core"
    prev.verify(patches,prev.W08);prev.verify(core,CORE);prev.verify(HERE,prev.SOURCES)
    prev.verify(HERE,{"qualify_power_page_r1.py":"f2c8c31ac6ea446fa6c1bbfac81e99953d4680d0",
                      "classic-exp02-power-page-r1.json":"df0fcfcc26f2d0548179480d0917d3a9d80b928f"})
    sys.path.insert(0,str(patches))
    import builder,builder_v2
    source_sha=prev.sha(a.baseline.read_bytes())
    original=builder.load(a.baseline);prev.req(prev.sha(original)==prev.BASELINE,"baseline")
    ref,_=builder_v2.build(original,builder.strict_json(patches/"original-reference.json"))
    prev.req(ref==original,"reference")
    m1=builder.strict_json(HERE/"classic-exp02-power-page-r1.json")
    m2=builder.strict_json(HERE/"classic-exp02-power-policy-r2.json")
    prev.req(m2["edits"]==m1["edits"]+EXTRA,"manifest")
    r1,_=builder_v2.build(original,m1);candidate,report=builder_v2.build(original,m2)
    again,r2=builder_v2.build(original,m2)
    prev.req(candidate==again and report==r2 and prev.sha(candidate)==R2 and prev.sha(r1)==prev.R1,"rebuild/hash")
    prev.req(report["changed_bytes"]==50 and report["configuration_preserved"] and report["outside_allowed_ranges_unchanged"],"diff")
    prev.req(not report["release_approved"] and not report["hardware_validated"],"approval")
    prev.req(len(report["crc_after"]["outer"])==10 and len(report["crc_after"]["inner"])==2,"checksums")
    _,w=builder_v2.verify(original);_,cw=builder_v2.verify(candidate);prev.req(w==cw,"W1")
    for base in (0x10000,0x30000):
        prev.req({i for i in range(0xfff0) if r1[base+i]!=candidate[base+i]}=={0xaA0,0x3e3c,0x3e64},"new code")
    result={};rejected=[]
    with tempfile.TemporaryDirectory(prefix="orico-w05-r2-") as tmp:
        tmp=Path(tmp);old=tmp/"original.bin";prior=tmp/"r1.bin";new=tmp/"r2.bin"
        old.write_bytes(original);prior.write_bytes(r1);new.write_bytes(candidate)
        opts={"preexec_fn":prev.no_core} if sys.platform!="win32" else {}
        for name in EXPECTED:
            src={"power":"test_power_policy_pages_abi11.c","select":"test_power_select_abi11.c"}.get(name,"test_"+name+"_native.c")
            exe=tmp/("test_"+name)
            subprocess.run([a.cc,"-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",str(core),
                str(core/"cpu.c"),str(HERE/src),"-o",str(exe)],check=True)
            args=[str(exe)]+([str(prior)] if name=="select" else [str(old),str(prior)] if name=="power" else [str(old)])+[str(new)]
            first=subprocess.check_output(args,text=True,**opts);second=subprocess.check_output(args,text=True,**opts)
            prev.req(first==second and json.loads(first)==EXPECTED[name],f"{name} regression")
            result[name]=json.loads(first)
        for i,name in enumerate(("allow-enable-again","wrong-default-changeable","wrong-saved-report")):
            bad=copy.deepcopy(m2);bad["id"]="negative-"+name;del bad["edits"][len(m1["edits"])+i]
            image,r=builder_v2.build(original,bad)
            prev.req(r["configuration_preserved"] and not r["release_approved"],"negative build")
            badpath=tmp/"negative.bin";badpath.write_bytes(image)
            args=[str(tmp/"test_select"),str(prior),str(badpath)] if i==0 else [str(tmp/"test_power"),str(old),str(prior),str(badpath)]
            proc=subprocess.run(args,capture_output=True,text=True,**opts)
            prev.req(proc.returncode!=0 and ("Assertion" in proc.stderr or "trap pc=" in proc.stderr),f"negative escaped {name}")
            badpath.unlink();rejected.append(name)
    prev.req(source_sha==prev.sha(a.baseline.read_bytes()),"input changed")
    print(json.dumps({"emulator_pin":PIN,"candidate_sha256":R2,"changed_bytes":50,"code_bytes":18,
      "outer_crc":10,"inner_checksum":2,"results":result,"negative_controls_rejected":rejected,
      "repeat_reports_identical":True,"configuration_preserved":True,"physical_park_proven":False,
      "hardware_validated":False,"release_approved":False},sort_keys=True,indent=2))
if __name__=="__main__":main()
