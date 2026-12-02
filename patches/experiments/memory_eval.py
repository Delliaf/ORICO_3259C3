"""W08.15: report-only linked memory helper candidates.

CODE-as-data counterexamples are explicit blockers, not ignored mismatches.
No generic image input or output. The known Hybrid is reconstructed from
its exact pinned source and manifest, then tested as a separate composition.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import exp02
import abi15_gate
base=exp02.base
HERE=Path(__file__).resolve().parent
NATIVE=HERE.parent/"native"
require=base.require
REGISTRY=(
 ("generic_read",0x59f7,25,"8e54e3964849734b0b4e8a16045bfc4abb1f27f2bb6d7698792420abb8a25ed1","1bde09dd24403be96a3afe5ece131754b392c638c91bfdb8bf8e8fcd97dae997"),
 ("generic_write",0x5a10,34,"244f1d722a2b2d42eeb132ee415de4392b1a8f4861bd180a30465fee9b7b749c","5ce810f2b895b5babeaf53be2b4c30af7651f802903a6506f4975fa03063fc83"),
 ("copy_xdata",0xab00,28,"ba4c66e8c39ad549824d6e388b6033599d9db5e5647fcf805267fe7a1fa791cf","54352bf43c9ea32821820e85f27c09b5406c621a51a7c051fda157094382ff64"),
 ("copy_code",0xab1c,29,"cdb7051e1b7f59e0a3c7ba2137c7d8a0da5450af2c9dfc6f72c6985420332510","285692f7a90b1cae928ac895af56a4b2e81e4ef0d59f6bf801dc98bfbe64c8e2"),
)
PREVIOUS=("status_dispatch","event_scan","carry_zero_ca3c","carry_zero_caa2")
PREVIOUS_SHA="8085893d8bc479b86726979b8b515c8238fa3c901c01291ad0aac34824ad672f"
COUNTS={"cases":474826,"pointer_pairs":262144,"copy_pairs":98304,"returns":285824,
        "unresolved_page_traps":1024,"denied_bus_traps":63120,"code_traps":10480,
        "exhaustive_code_reads":114378,"copy_code_bytes":2635984}
MUTANTS=(("read_kind",0,1,1,2),("store_value",1,14,0xe8,0xe9),
         ("copy_xdata_step",2,18,0xa3,0x00),("copy_code_step",3,19,0xa3,0x00))
def compile_once(td,index):
    name,start,size,_,digest=REGISTRY[index]
    ver=base.run(["sdcc","--version"],td).splitlines()[0]
    require("4.5.0 #15242" in ver,"unpinned SDCC")
    base.run(["sdcc","-mmcs51","--model-small","--std-c11","--opt-code-size",f"-DHELPER={index}",
              "-c",NATIVE/"memory_helpers.c","-o","helper.rel"],td)
    base.run(["sdcc","-mmcs51","--model-small","--code-loc",hex(start),"--code-size",hex(size),
              "--iram-size","0x100","-o","helper.ihx","helper.rel"],td)
    mem=base.parse_ihx((td/"helper.ihx").read_text())
    require(set(mem)==set(range(start,start+size)),"helper linked extent")
    body=bytes(mem[i] for i in range(start,start+size))
    require(base.legacy.sha(body)==digest,"helper linked digest")
    mt=(td/"helper.map").read_text()
    areas=re.findall(r"^([A-Z][A-Z0-9_]*)\s+([0-9A-Fa-f]{8})\s+([0-9A-Fa-f]{8})\s+=\s+\d+\.\s+bytes",mt,re.M)
    nonempty=[(k,int(a,16),int(n,16)) for k,a,n in areas if int(n,16)]
    require(len(nonempty)==3 and dict((k,(a,n)) for k,a,n in nonempty)==
            {"REG_BANK_0":(0,8),"DSEG":(0,8),"CSEG":(start,size)},"helper memory map")
    require(base.symbol(mt,"_w08_memory")==start,"helper entry")
    return body,{"name":name,"window":"W2","banks":[0,1],"entry":hex(start),
                 "linked_size":size,"reserved_size":size,"sha256":digest,"compiler":ver,
                 "new_stack_bytes":0,"new_static_iram_bytes":0,"new_xram_bytes":0,
                 "standalone_abi_proven":False,"physical_irq_proven":False}
def prepare(raw,td):
    windows=base.verify_original(raw)
    edits=[];reports=[]
    for i,(_,start,size,old_hash,_) in enumerate(REGISTRY):
        old=windows[0][start:start+size]
        require(all(base.legacy.sha(w[start:start+size])==old_hash for w in windows),"helper original bytes")
        a=td/f"compile-{i}-a";b=td/f"compile-{i}-b";a.mkdir();b.mkdir()
        code,report=compile_once(a,i)
        require(compile_once(b,i)==(code,report),"non-reproducible helper")
        edits.append(exp02.identity.manifest_edit(start,old,code,"F08"));reports.append(report)
    return edits,reports
def manifest(edits):
    return {"schema":2,"id":"EXP-20261203-w08-memory-helpers","baseline_sha256":base.legacy.SHA,
            "mode":"nas-classic","status":"experimental-not-approved","edits":edits}
def previous(raw,recovery_root,td):
    # Recompile exact old four-module candidate; not a new qualification run.
    modules=exp02.multi.select(PREVIOUS);windows=base.verify_original(raw)
    codes={};edits=[]
    for m in modules:
        md=td/m.name;md.mkdir()
        code,_=m.compile(md);codes[m.name]=code
        edits.append(exp02.identity.manifest_edit(m.start,windows[0][m.start:m.end],code,m.finding))
    native,_=base.packer.build(raw,manifest(edits))
    exp02.multi.verify_packed(raw,native,modules,codes)
    src=recovery_root.resolve()/"research/recovery/classic"
    exp02.verify_files(src,exp02.W05_FILES)
    classic=base.legacy.strict_json(src/"classic-exp02.json")
    prefix,_=exp02.f03.prepare(raw,modules);end,_=exp02.f03_capacity.prepare(raw,modules)
    packed,report,m=exp02.construct(raw,native,modules,classic,prefix,end,True)
    require(report["output_sha256"]==PREVIOUS_SHA,"previous Hybrid hash mismatch")
    return packed,m
def views(image,td,label):
    paths=[]
    for i,p in enumerate(base.packer.W2):
        f=td/f"{label}-{i}.bin";f.write_bytes(image[p:p+base.LIMIT]);paths.append(f)
    return paths
def matrix(exe,old,new,td):
    r=json.loads(base.run([exe,*old,*new],td,timeout=180))
    require(all(type(r.get(k)) is int and r[k]==v for k,v in COUNTS.items()),"incomplete memory matrix")
    return r
def changed_code(raw,packed):
    # Independent exhaustive count, not the C harness result.
    return sum(a!=b for p in base.packer.W2 for a,b in zip(raw[p:p+base.LIMIT],packed[p:p+base.LIMIT]))
def observe(exe,old,raw,packed,td,label):
    base.packer.verify(packed)
    r=matrix(exe,old,views(packed,td,label),td)
    delta=changed_code(raw,packed)
    # sampled pointer cases may add additional observations to the exhaustive count.
    require(r["code_read_differences"]>=delta,"missed CODE-as-data counterexample")
    if delta==0:require(r["code_read_differences"]==0 and r["copy_code_differences"]==0,"unexpected no-op data change")
    return {**r,"distinct_changed_code_addresses_both_banks":delta,
            "conditional_local_abi_match":True,"global_code_data_equivalence_proven":False,
            "code_data_reachability_proven":False,"candidate_sha256":base.legacy.sha(packed)}
def evaluate(raw,root,recovery_root):
    require(base.legacy.sha(raw)==base.legacy.SHA,"baseline")
    with tempfile.TemporaryDirectory(prefix="orico-w08-memory-") as directory:
        td=Path(directory);abi15_gate.verify_sources(root.resolve(),td);core=td/"emulator/core"
        edits,reports=prepare(raw,td);new,report=base.packer.build(raw,manifest(edits))
        prior,prior_m=previous(raw,recovery_root,td)
        combined,cr=base.packer.build(raw,{**prior_m,"edits":[*prior_m["edits"],*edits]})
        for img in (new,prior,combined):
            require(all(raw[p:p+n]==img[p:p+n] for p,n in base.packer.W1),"unexpected W1 change")
            require(raw[0x40000:]==img[0x40000:],"unexpected config change")
        exe=td/"diff"
        base.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",core,
                  NATIVE/"differential_memory.c",core/"cpu.c","-o",exe],td)
        old=views(raw,td,"stock")
        results={label:observe(exe,old,raw,img,td,label) for label,img in
                 (("reference",raw),("helpers_only",new),("prior_hybrid",prior),("combined",combined))}
        rejected=[]
        for name,i,off,a,b in MUTANTS:
            bad=[dict(e) for e in edits]
            code=bytearray.fromhex(bad[i]["replacement"])
            require(code[off]==a,"mutation precondition")
            code[off]=b;bad[i]["replacement"]=code.hex()
            mutant,mr=base.packer.build(raw,manifest(bad))
            require(mr["configuration_preserved"] and not mr["release_approved"],"mutation structure")
            p=subprocess.run([str(x) for x in (exe,*old,*views(mutant,td,"bad"))],cwd=td,
                             capture_output=True,text=True,timeout=180)
            require(p.returncode==1 and "FAIL line " in p.stderr,"mutation escaped: "+name)
            rejected.append(name)
        return {"schema":1,"experiment":"W08_memory_helpers","emulator_pin":abi15_gate.PIN,
                "modules":reports,"results":results,"crc_valid_mutants_rejected":rejected,
                "helpers_structural":report,"combined_structural":cr,
                "profile_integration":"blocked pending proven CODE-data, entry and IRQ reachability",
                "full_combined_regression_run":False,"ucsim_run":False,"hardware_validated":False,
                "release_approved":False,"image_exported":False}
def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline",type=Path);p.add_argument("--abi15-root",type=Path,required=True)
    p.add_argument("--recovery-root",type=Path,required=True)
    a=p.parse_args(argv)
    try:print(json.dumps(evaluate(base.legacy.load(a.baseline),a.abi15_root,a.recovery_root),indent=2,sort_keys=True))
    except (OSError,ValueError,TypeError,RuntimeError,subprocess.TimeoutExpired) as e:
        print("FAIL: "+str(e),file=sys.stderr);return 1
    return 0
if __name__=="__main__":sys.exit(main())
