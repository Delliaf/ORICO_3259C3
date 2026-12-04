"""EXP04 capacity provenance, not a capacity-safety certificate."""
import hashlib
import json
from pathlib import Path
import subprocess
import build as base
import identity
import f03
import f03_end
import f03_capacity
import multi

HERE=Path(__file__).resolve().parent
COUNTS={"cases":17280,"identify_source_pairs":7680,"indexed_source_pairs":3600,
        "shared_source_pairs":4080,"promotion_pairs":384,"capacity16_fragment_pairs":6144,
        "zero_table_count_pairs":128,"subtract_hypothesis_pairs":6144,
        "unmap_capacity_boundary_pairs":3072,"out_of_capacity_accepted_pairs":2048,
        "within_capacity_accepted_pairs":1024,"original_steps":1779648,"candidate_steps":1626048}
SPANS=((0x1a33,0x1ae0),(0x7868,0x7913),(0x503c,0x5096),(0xab00,0xab1c))
MUTATIONS=(("identify_width_branch",0x1a42,0x60,0x70),
           ("promotion_destination_index",0x78ae,0x35,0x40),
           ("capacity_consumer_index",0x5046,0x43,0x40),
           ("capacity_output_order",0x5068,0xc5,0xc4))
require=base.require

def check_layout(modules):
    for m in modules:
        require(not any(multi.overlaps((m.start,m.end),p) for p in SPANS),"capacity dependency overlap")

def summary(result,checked=False):
    expected={**COUNTS,"out_of_capacity_accepted_pairs":0,"candidate_steps":2235328} if checked else COUNTS
    require(result==expected and all(type(v) is int for v in result.values()),"capacity provenance matrix incomplete")

def gate(raw,packed,manifest,core,td,checked=False):
    """Caller supplies verified session core. Only exact EXP04/05 accepted."""
    require(base.legacy.sha(raw)==base.legacy.SHA,"capacity baseline")
    base.packer.verify(packed)
    for p in base.packer.W2:
        require(base.legacy.sha(packed[p+f03.START:p+f03.END])==f03.COMPILED and
                base.legacy.sha(packed[p+f03_end.START:p+f03_end.END])==(f03_capacity.COMPILED if checked else f03_end.COMPILED),
                "capacity experiment requires exact EXP04/05")
        for a,b in SPANS:
            require(raw[p+a:p+b]==packed[p+a:p+b],"capacity dependency changed")
    exe=td/"capacity-guard"
    base.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",core,
              HERE/"capacity_guard.c",core/"cpu.c","-o",exe],td)
    def views(image,label):
        paths=[]
        for i,p in enumerate(base.packer.W2):
            path=td/f"capacity-{label}-{i}.bin"
            path.write_bytes(image[p:p+base.LIMIT]);paths.append(path)
        return paths
    old=views(raw,"stock");new=views(packed,"candidate")
    mode=["checked"] if checked else []
    result=json.loads(base.run([exe,*old,*new,*mode],td,timeout=120));summary(result,checked)
    rejected=[]
    for name,o,a,b in MUTATIONS:
        # Mutate both sides. Differential equality alone cannot reject these.
        edit=identity.manifest_edit(o,bytes([a]),bytes([b]),"F03")
        stock_mutant,sr=base.packer.build(raw,{**manifest,"id":"capacity-stock-"+name,"edits":[edit]})
        candidate_mutant,cr=base.packer.build(raw,{**manifest,"id":"capacity-candidate-"+name,
                                                  "edits":[*manifest["edits"],edit]})
        require(sr["configuration_preserved"] and cr["configuration_preserved"] and
                not sr["release_approved"] and not cr["release_approved"],"capacity negative structure")
        bad_old=views(stock_mutant,"bad-stock");bad_new=views(candidate_mutant,"bad-candidate")
        p=subprocess.run([str(x) for x in (exe,*bad_old,*bad_new,*mode)],cwd=td,capture_output=True,text=True,timeout=120)
        require(p.returncode==1 and "FAIL line " in p.stderr,"capacity oracle missed "+name)
        rejected.append(name)
    return {**result,"negative_controls_rejected":rejected,
            "out_of_capacity_rejected_pairs":2048 if checked else 0,
            "synthetic_capacity_check_passed":checked,
            "source":"IDENTIFY 36C8/3678 -> 3E08+6*index or 3F98 -> 4CFE+78h*context",
            "consumer":"READ CAPACITY(16) local fragment, IRAM43 index, explicit subtract-one model",
            "capacity_validation_proven":False,"capacity_table_freshness_proven":False,
            "physical_port_mapping_proven":False,"hardware_arithmetic_proven":False,
            "capacity_observation_is_local":True,"out_of_capacity_counterexample_is_local":not checked,"actual_dsm_dispatch_proven":False,
            "hardware_validated":False,"release_approved":False}
