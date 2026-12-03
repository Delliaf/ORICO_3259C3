"""W08 separate W05 R1/E1/E2 integration. No EXP05/Native composition or image output."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import exp02
import abi15_gate
import latest_gate
import session_gate
import parking
import durability
import trim_guard
base=exp02.base
HERE=Path(__file__).resolve().parent
require=base.require
W05="080d8eae2627e331095773191e85fa384264735b"
R1="015f006652e1de8135850acb1113c5889b7ae01477aabd80386ffa0decab7491"
E1="ad888728b9c9a82fc9f1be73b992107f18f84c2c0fbf96b48ce41d1dd65e7801"
E2="50ea61e565d2e8254dd19248fcd10e4d38a24051a568a2ca826529add0211ee3"
PINS_SHA="a8363600dd2135023d085c1d671aafe0e2cb531d761dd642427e4b9f3d2ff878"
FILES=("classic-exp02-power-page-r1.json","classic-exp02-r1-error-fallback.json","classic-exp02-r1-error-latch.json")
REF={"response_pairs":9216,"local_good":2688,"local_check_condition":5760,"recovery_good":2304,"changed_status_good":1536,"active_recovery_good":1152,"blocked_response_pairs":768,"wait_link_pairs":16,"b974_return_pairs":8,"b974_stall_pairs":8,"fixed_local_good_pairs":0,"prior_error_overrides":0,"candidate_good":2688,"candidate_check_condition":5760,"candidate_recovery_good":2304,"counted_instructions_both":18678480}
FALLBACK=dict(REF,fixed_local_good_pairs=2304,prior_error_overrides=2304,candidate_good=384,candidate_check_condition=8064,candidate_recovery_good=0,counted_instructions_both=20889488)
LATCH=dict(FALLBACK,prior_error_overrides=0,counted_instructions_both=20878080)
OWNER={"ingress_pairs":128,"stale_slot_cleared_pairs":64,"strict_e8_pairs":128,"inconsistent_local_pairs":64,"stock_good_with_sense_pairs":16,"e2_check_without_sense_pairs":16,"e2_stale_slot_overwrite_pairs":16,"out_of_range_context_pairs":16,"counted_instructions_both":489048}
MUTANTS=(("invert_guard",0xac14,"60","70"),("skip_fallback",0xac15,"ca","01"),("omit_pulse",0xabff,"12ddef","000000"),("wrong_flag",0xac13,"42","40"))
OWNER_MUTANTS=(("retain_flag_at_ingress",0xc085,"e4","04"),("skip_slot_clear",0xd16d,"70","80"),("wrong_lane",0x55dd,"40","41"),("disable_context_guard",0xccb1,"50","80"))
def verify_pins(root,td):
    data=(HERE/"e2-pins.json").read_bytes()
    require(base.legacy.sha(data)==PINS_SHA,"E2 pin digest")
    pins=json.loads(data)
    require(pins["schema"]==1 and len(pins["sources"])==11,"E2 source inventory")
    for x in pins["sources"]:
        p=Path(x["path"])
        require(not p.is_absolute() and ".." not in p.parts and p.parts[0]=="deps","E2 path")
        b=(root/p.relative_to("deps")).read_bytes()
        require(hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==x["sha"],"E2 blob "+str(p))
        out=td/p;out.parent.mkdir(parents=True,exist_ok=True);out.write_bytes(b)

def compose(raw,src):
    require(base.legacy.sha(raw)==base.legacy.SHA,"baseline")
    ms=[base.legacy.strict_json(src/p) for p in FILES]
    require(all(m["edits"][:-1]==ms[0]["edits"] for m in ms[1:]),"E1/E2 must extend R1 alone")
    require([int(e["offset"],16) for e in ms[2]["edits"]]==[0x20ad,0x20b7,0x6a99,0x3e45,0xabff],"E2 exact scope")
    results=[]
    for m,digest,n in zip(ms,(R1,E1,E2),(44,84,90)):
        img,report=base.packer.build(raw,m)
        require(base.legacy.sha(img)==digest and report["changed_bytes"]==n and report["configuration_preserved"] is True and report["outside_allowed_ranges_unchanged"] is True,"profile digest")
        require(base.packer.build(raw,m)==(img,report),"repack nondeterminism")
        require(base.packer.verify(raw)[1]==base.packer.verify(img)[1],"W1 changed")
        require(len(report["crc_after"]["outer"])==10 and len(report["crc_after"]["inner"])==2,"checksums")
        results.append((img,report,m))
    return results

def run_matrix(exe,cmd,expected,td):
    result=base.run([exe,*cmd],td,timeout=180)
    require(json.loads(result)==expected and base.run([exe,*cmd],td,timeout=180)==result,"matrix mismatch or nondeterminism")
    return json.loads(result)

def mutant(raw,m,offset,before,after,inside):
    m=copy.deepcopy(m);m["id"]="negative-e2"
    if inside:
        e=m["edits"][-1];b=bytearray.fromhex(e["replacement"]);i=offset-int(e["offset"],16)
        require(b[i:i+len(bytes.fromhex(before))]==bytes.fromhex(before),"mutation precondition")
        b[i:i+len(bytes.fromhex(before))]=bytes.fromhex(after);e["replacement"]=b.hex()
    else:m["edits"].append({"finding":"F08","window":"W2","bank":"both","offset":hex(offset),"expected":before,"replacement":after})
    img,report=base.packer.build(raw,m)
    require(report["configuration_preserved"] and not report["release_approved"],"mutation structural")
    return img

def local(raw,td,src,core,images):
    paths=[]
    for name,img in zip(("original","r1","e1","e2"),(raw,*(x[0] for x in images))):
        path=td/(name+".bin");path.write_bytes(img);paths.append(path)
    exes=[]
    for name in ("test_rw_completion_abi15.c","test_error_owner_ingress_abi15.c"):
        exe=td/name.removesuffix(".c")
        base.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",core,core/"cpu.c",src/name,"-o",exe],td)
        exes.append(exe)
    a,b,c,d=paths
    results={"stock_r1":run_matrix(exes[0],[a,b],REF,td),"r1_e1":run_matrix(exes[0],[b,c,"experimental"],FALLBACK,td),
             "r1_e2":run_matrix(exes[0],[b,d,"latch"],LATCH,td),"owner":run_matrix(exes[1],[b,d],OWNER,td)}
    rejected=[]
    for cases,exe,extra,inside in ((MUTANTS,exes[0],["latch"],True),(OWNER_MUTANTS,exes[1],[],False)):
        for name,offset,before,after in cases:
            f=td/"negative.bin";f.write_bytes(mutant(raw,images[2][2],offset,before,after,inside))
            p=subprocess.run([str(x) for x in (exe,b,f,*extra)],cwd=td,capture_output=True,text=True,timeout=120,preexec_fn=parking.no_core)
            require(p.returncode!=0 and ("Assertion" in p.stderr or "trap " in p.stderr),"E2 mutation escaped: "+name)
            rejected.append(name);f.unlink()
    return {"results":results,"crc_valid_mutants_rejected":rejected,"repeat_identical":True}

def evaluate(raw,root,stage):
    with tempfile.TemporaryDirectory(prefix="orico-w08-e2-") as directory:
        td=Path(directory);verify_pins(root,td)
        src=td/"deps/w05-e2/research/recovery/classic";core=td/"deps/emu-e2/emulator/core"
        images=compose(raw,src);img,report,m=images[2]
        result={"schema":1,"experiment":"W08-E2-separate","source_pin":W05,"stage":stage,"structural":report,
                "reference_r1_sha256":R1,"reference_e1_sha256":E1,"e2_sha256":E2,
                "exp05_combined":False,"hardware_validated":False,"release_approved":False,"image_exported":False}
        if stage=="local":result["local"]=local(raw,td,src,core,images)
        else:
            result["w03"]=trim_guard.gate(raw,img,root/"emu-w08")
            result["w04"]=durability.gate(raw,img,root/"emu-w08")
            w05src=root/"w05/research/recovery/classic";w05core=root/"emu-w05/emulator/core"
            exp02.verify_files(w05src,exp02.W05_FILES);exp02.verify_files(w05core,exp02.W05_CORE)
            result["parking"]=parking.gate(raw,img,m,w05src/"test_parking_native.c",w05core,td)
            result["identity_timer"]=exp02.w05_test(raw,img,root/"w05",root/"emu-w05",td)
            result["abi9"]=session_gate.gate(raw,img,root/"emu-abi9",manifest=m,taskfile_source=w05src/"test_taskfile_abi8.c")
            result["abi15"]=abi15_gate.gate(raw,img,root/"emu-abi15")
        return result

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("baseline",type=Path);p.add_argument("--deps",type=Path,required=True)
    p.add_argument("--stage",choices=("local","regression"),required=True);a=p.parse_args()
    print(json.dumps(evaluate(base.legacy.load(a.baseline),a.deps.resolve(),a.stage),sort_keys=True,indent=2))
if __name__=="__main__":main()
