"""Report-only cross-window Hybrid experiment: W1b0 + exact W08.13 W2."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import memory_eval as mem
import w1_eval as w1
import abi15_gate as a15
import placement_gate as placement
import exp02
import latest_gate
import carry_zero
import capacity_guard
import taskfile_guard
base=exp02.base
HERE=Path(__file__).resolve().parent
CURRENT="340534fd15c62f6fc96e588ecad42252d02808b2"
require=base.require

def verify_current(root,dest):
    pins=base.legacy.strict_json(HERE/"abi15-c09b-pins.json")
    require(pins["commit"]==CURRENT and len(pins["files"])==53,"C09B pin inventory")
    for path,sha in pins["files"].items():
        p=Path(path)
        require(not p.is_absolute() and ".." not in p.parts and p.parts[0]=="emulator","dependency path")
        data=(root/p).read_bytes()
        require(hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==sha,"C09B source mismatch: "+path)
        out=dest/p;out.parent.mkdir(parents=True,exist_ok=True);out.write_bytes(data)

def compose(raw,prior,prior_manifest,edits):
    require(base.legacy.sha(raw)==base.legacy.SHA and base.legacy.sha(prior)==mem.PREVIOUS_SHA,"baseline/prior")
    require(len(edits)==len(w1.REGISTRY),"W1 registry size")
    for e,(_,start,size,caller,old,new) in zip(edits,w1.REGISTRY):
        require(e["window"]=="W1" and type(e["bank"]) is int and e["bank"]==0 and
                int(e["offset"],16)==start and len(bytes.fromhex(e["expected"]))==size and
                base.legacy.sha(bytes.fromhex(e["expected"]))==old and
                base.legacy.sha(bytes.fromhex(e["replacement"]))==new,"unregistered W1 edit")
    require(all(e["window"]=="W2" and e["bank"]=="both" for e in prior_manifest["edits"]),"prior W2 only")
    m={**prior_manifest,"id":"EXP-20261203-w08-cross-window","edits":[*prior_manifest["edits"],*edits]}
    packed,report=base.packer.build(raw,m)
    standalone,_=base.packer.build(raw,w1.manifest(edits))
    _,old=base.packer.verify(raw);_,solo=base.packer.verify(standalone);_,new=base.packer.verify(packed)
    require(new[0]==solo[0] and new[1]==old[1],"W1 composition")
    for p in base.packer.W2:
        require(packed[p:p+0xfff0]==prior[p:p+0xfff0],"W2 composition")
    require(packed[0x20000:]==prior[0x20000:],"bank1 composition")
    require(all(packed[p+0x400:p+0x1000]==raw[p+0x400:p+0x1000] for p in (0,0x20000)) and packed[0x40000:]==raw[0x40000:],"configuration")
    require(base.packer.build(raw,{**m,"edits":list(reversed(m["edits"]))})[0]==packed,"edit-order dependence")
    require(base.packer.build(raw,m)==(packed,report),"repack nondeterminism")
    return packed,report,m,old,new

def probe(raw,packed,manifest,root,td,suite):
    if suite=="startup":a15.verify_sources(root,td)
    else:verify_current(root,td)
    for name in ("cross_views.py","cross_probe.py","abi15_probe.py"):
        shutil.copyfile(HERE/name,td/name)
    (td/"original.bin").write_bytes(raw);(td/"candidate.bin").write_bytes(packed)
    (td/"manifest.json").write_text(json.dumps(manifest))
    base.run([sys.executable,"-E","-s","-B","-m","emulator.tools.build"],td)
    result=json.loads(base.run([sys.executable,"-E","-s","-B",td/"cross_probe.py","original.bin","candidate.bin",
                               base.legacy.sha(packed),"manifest.json",suite],td,timeout=420))
    require(result["identical_results"] is True,"cross-window oracle")
    return result

def evaluate(raw,roots,caller_source):
    require(base.legacy.sha(raw)==base.legacy.SHA,"baseline")
    with tempfile.TemporaryDirectory(prefix="orico-w08-cross-") as directory:
        td=Path(directory)
        def work(name):
            p=td/name;p.mkdir();return p
        edits,modules=w1.prepare(raw,work("w1"))
        prior,pm=mem.previous(raw,roots["w05"],work("prior"))
        packed,report,m,old,new=compose(raw,prior,pm,edits)
        # Reuse the exact caller source, independently validate the final decoded view.
        core=work("caller");a15.verify_sources(roots["abi15"],core)
        source=caller_source.read_bytes()
        require(hashlib.sha1(b"blob "+str(len(source)).encode()+b"\0"+source).hexdigest()==w1.G_BLOB,"caller pin")
        (core/"caller.c").write_bytes(source);exe=core/"replay";cpu=core/"emulator/core"
        base.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",cpu,
                  core/"caller.c",cpu/"cpu.c","-o",exe],core)
        require(w1.replay(exe,old[0][:-4],"stock",core)==w1.replay(exe,new[0][:-4],"candidate",core),"W1 caller regression")
        require(base.legacy.sha((core/"stock.tsv").read_bytes())==w1.TRACE_SHA,"caller trace")
        startup=probe(raw,packed,m,roots["abi15"],work("startup"),"startup")
        c09b=probe(raw,packed,m,roots["c09b"],work("c09b"),"c09b")
        # Actual final packed W2 views, not a projection: local guards with explicit independent oracles.
        w04=exp02.durability.gate(raw,packed,roots["w08"])
        _,prefix_compiler=exp02.f03.prepare(raw,exp02.multi.select(mem.PREVIOUS))
        _,end_compiler=exp02.f03_capacity.prepare(raw,exp02.multi.select(mem.PREVIOUS))
        w03=exp02.f03_capacity.gate(raw,packed,m,roots["w08"],end_compiler,prefix_compiler)
        w05=exp02.w05_test(raw,packed,roots["w05"],roots["w05core"],work("w05"))
        cap=capacity_guard.gate(raw,packed,m,cpu,work("capacity"),checked=True)
        task=work("taskfile")
        (task/"original.bin").write_bytes(raw);(task/"candidate.bin").write_bytes(packed)
        tf=taskfile_guard.gate(raw,packed,m,roots["w05"]/"research/recovery/classic/test_taskfile_abi8.c",cpu,task)
        scan=exp02.event_scan.packed_diff([raw[p:p+base.LIMIT] for p in base.packer.W2],
                    [packed[p:p+base.LIMIT] for p in base.packer.W2],roots["w08"],work("scan"))
        carry=exp02.multi.final_carry(raw,packed,exp02.multi.select(mem.PREVIOUS),roots["w08"],work("carry"))
        pos=placement.gate(raw,packed,roots["abi15"],roots["ghidra"],True)
        # Historical parking/session/main-loop gates explicitly require unchanged W1.
        # Do not silently relax these restrictions or claim their execution on the joint image.
        return {"schema":1,"experiment":"W08_cross_window_exp05","modules_w1":modules,
                "modules_w2":list(mem.PREVIOUS),"structural":report,"prior_w2_sha256":mem.PREVIOUS_SHA,
                "w1_caller_pairs":768,"w1_trace_sha256":w1.TRACE_SHA,
                "startup_abi15":startup,"c09b_abi15":{"pin":CURRENT,**c09b},
                "w04":w04,"w03":w03,"w05":w05,"capacity":cap,"taskfile":tf,
                "packed_scan":scan,"packed_carry":carry,"placement":pos,
                "historical_full_suite_on_joint_image":False,
                "historical_w2_code_byte_identical":True,
                "historical_excluded":["ABI9 session","ABI14 main-loop","parking: W1 equality precondition"],
                "standalone_native":False,"global_irq_proven":False,"physical_transport_proven":False,
                "code_data_reachability_proven":False,"release_approved":False,"hardware_validated":False,"image_exported":False}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("baseline",type=Path)
    p.add_argument("--deps",type=Path,required=True)
    p.add_argument("--caller-source",type=Path,required=True);a=p.parse_args(argv)
    roots={k:a.deps.resolve()/v for k,v in (("abi15","abi15"),("c09b","emu-c09b"),("w08","emu-w08"),("w05","w05"),("w05core","emu-w05"),("ghidra","ghidra-w08"))}
    try:print(json.dumps(evaluate(base.legacy.load(a.baseline),roots,a.caller_source),sort_keys=True,indent=2))
    except (OSError,ValueError,TypeError,RuntimeError,subprocess.TimeoutExpired) as e:
        print("FAIL: "+str(e),file=sys.stderr);return 1
    return 0
if __name__=="__main__":sys.exit(main())
