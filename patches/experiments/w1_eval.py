"""Report-only first W1b0 target integration. Not a release profile."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/"native"))
import abi15_gate
base=abi15_gate.base
HERE=Path(__file__).resolve().parent
REGISTRY=(
 ("startup_acd0",0xacd0,11,0x93ab,"788e6d4f15510e0f4d1a45c9fb2d4c8a4c2f91bca7fc6de3cc40fd96b8d1451e","bb132bde30a7627d71d302ad494537b546e6af879e291f876088125762dafdd7"),
 ("startup_a999",0xa999,23,0x93ae,"18c0926caf7fb8385f9b364658046c41593903475aaea8a13165fa51d70b2414","2f1a53554f307686c92e0a2a2682282bcd39dae7588b0a4f214355de26914f3f"),
 ("startup_a5d4",0xa5d4,35,0x93a5,"7d5311ed75ced4ad393459682b8cd153100503e6aab4bde4539d72fed24159aa","24d92d858fe6c748e93500ba44ae916a72a1d583202c7c1195ce8e087bb92c3f"),
)
G_PIN="86bf70e6019388d5a821d055bfa9963be3306ea6"
G_BLOB="0349c77e9c8155076bd06648f3ed0b8ad38c08da"
TRACE_SHA="b9061de2b9ac88163169ca2e348ff85cd8ec4657b6e22cc416801dc5ee9ae234"
require=base.require

def compile_once(td,i):
    name,start,size,caller,_,digest=REGISTRY[i]
    version=base.run(["sdcc","--version"],td).splitlines()[0]
    require("4.5.0 #15242" in version,"unpinned SDCC")
    base.run(["sdcc","-mmcs51","--model-small","--std-c11","--opt-code-size",f"-DINIT={i}",
              "-c",HERE.parent/"native/w1_init.c","-o","init.rel"],td)
    base.run(["sdcc","-mmcs51","--model-small","--code-loc",hex(start),"--code-size",hex(size),
              "--iram-size","0x100","-o","init.ihx","init.rel"],td)
    mem=base.parse_ihx((td/"init.ihx").read_text())
    require(set(mem)==set(range(start,start+size)),"W1 linked extent")
    body=bytes(mem[j] for j in range(start,start+size))
    require(base.legacy.sha(body)==digest,"W1 linked digest")
    mt=(td/"init.map").read_text()
    areas=re.findall(r"^([A-Z][A-Z0-9_]*)\s+([0-9A-Fa-f]{8})\s+([0-9A-Fa-f]{8})\s+=\s+\d+\.\s+bytes",mt,re.M)
    live=[(k,int(a,16),int(n,16)) for k,a,n in areas if int(n,16)]
    require(len(live)==3 and {k:(a,n) for k,a,n in live}==
            {"REG_BANK_0":(0,8),"DSEG":(0,8),"CSEG":(start,size)},"W1 linked map")
    require(base.symbol(mt,"_w08_w1_init")==start,"W1 entry mismatch")
    return body,{"name":name,"window":"W1","bank":0,"entry":hex(start),"caller":hex(caller),
                 "linked_size":size,"reserved_size":size,"sha256":digest,"compiler":version,
                 "new_stack_bytes":0,"new_static_iram_bytes":0,"new_xram_bytes":0,
                 "irq_proven":False,"global_code_data_equivalence_proven":False}

def manifest(edits):
    return {"schema":2,"id":"EXP-20261203-w08-w1-init","baseline_sha256":base.legacy.SHA,
            "mode":"nas-classic","status":"experimental-not-approved","edits":edits}

def prepare(raw,td):
    _,dec=base.packer.verify(raw)
    edits=[];modules=[]
    for i,(_,start,size,caller,orig,_) in enumerate(REGISTRY):
        old=dec[0][start:start+size]
        require(base.legacy.sha(old)==orig,"W1 original span mismatch")
        require(dec[0][caller:caller+3]==bytes([0x12,start>>8,start&255]),"W1 original caller mismatch")
        a=td/f"compile-{i}-a";b=td/f"compile-{i}-b";a.mkdir();b.mkdir()
        code,report=compile_once(a,i)
        require(compile_once(b,i)==(code,report),"W1 nondeterministic build")
        edits.append({"finding":"F08","window":"W1","bank":0,"offset":f"0x{start:04X}",
                      "expected":old.hex(),"replacement":code.hex()})
        modules.append(report)
    return edits,modules

def check_image(raw,packed,edits):
    before,dec=base.packer.verify(raw);after,new=base.packer.verify(packed)
    expected=bytearray(dec[0][:-4])
    for edit in edits:
        require(edit["window"]=="W1" and type(edit["bank"]) is int and edit["bank"]==0,"W1 bank policy")
        off=int(edit["offset"],16);a=bytes.fromhex(edit["expected"]);b=bytes.fromhex(edit["replacement"])
        require(expected[off:off+len(a)]==a and len(a)==len(b),"W1 decoded precondition")
        expected[off:off+len(a)]=b
    require(expected==new[0][:-4] and dec[1]==new[1],"decoded W1 mismatch")
    require(raw[0x20000:]==packed[0x20000:] and raw[0x10000:0x1fff0]==packed[0x10000:0x1fff0] and
            raw[0x400:0x1000]==packed[0x400:0x1000],"unexpected other bank/W2/config change")
    require(len(after["outer"])==10 and len(after["inner"])==2 and before["inner"][1]==after["inner"][1],
            "checksum inventory/bank1 mismatch")
    return dec[0][:-4],new[0][:-4]

def replay(exe,code,path,td):
    view=td/(path+".bin");trace=td/(path+".tsv")
    view.write_bytes(code)
    log=base.run([exe,view,trace],td)
    require("W1_STARTUP_NATIVE_PASS cases=768 steps=13568" in log,"W1 caller matrix incomplete")
    return trace.read_bytes()

def evaluate(raw,root,caller_source):
    require(base.legacy.sha(raw)==base.legacy.SHA,"baseline")
    source=caller_source.read_bytes()
    require(hashlib.sha1(b"blob "+str(len(source)).encode()+b"\0"+source).hexdigest()==G_BLOB,"Ghidra harness pin")
    with tempfile.TemporaryDirectory(prefix="orico-w08-w1-") as directory:
        td=Path(directory);abi15_gate.verify_sources(root.resolve(),td);core=td/"emulator/core"
        edits,modules=prepare(raw,td)
        (td/"caller.c").write_bytes(source);exe=td/"replay"
        base.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",core,
                  td/"caller.c",core/"cpu.c","-o",exe],td)
        _,original=base.packer.verify(raw)
        trace=replay(exe,original[0][:-4],"original",td)
        require(base.legacy.sha(trace)==TRACE_SHA,"upstream caller trace mismatch")
        results={}
        for label,selected in [(m["name"],[e]) for m,e in zip(modules,edits)]+[("combined",edits)]:
            packed,report=base.packer.build(raw,manifest(selected))
            old,new=check_image(raw,packed,selected)
            require(replay(exe,new,label,td)==trace,"W1 caller differential mismatch")
            require(base.packer.build(raw,manifest(selected))==(packed,report),"W1 repack nondeterminism")
            results[label]={"structural":report,"caller_pairs":768,"retired_instructions_each":13568,
                            "trace_sha256":TRACE_SHA,"changed_decoded_code_bytes":sum(a!=b for a,b in zip(old,new))}
        # Each mutant is correctly packed; the independent ordered-bus oracle must reject.
        rejected=[]
        for i,e in enumerate(edits):
            bad=dict(e);code=bytearray.fromhex(e["replacement"])
            pos=(1,1,1)[i];code[pos]^=1;bad["replacement"]=code.hex()
            img,_=base.packer.build(raw,manifest([bad]))
            _,new=check_image(raw,img,[bad])
            view=td/f"mutant-{i}.bin";view.write_bytes(new)
            p=subprocess.run([str(exe),str(view),str(td/f"mutant-{i}.tsv")],cwd=td,capture_output=True,text=True,timeout=60)
            require(p.returncode!=0 and "Assertion" in p.stderr,"W1 mutant escaped")
            rejected.append(modules[i]["name"])
        packed,report=base.packer.build(raw,manifest(edits))
        for filename in ("abi15_probe.py","w1_boot_probe.py"):
            shutil.copyfile(HERE/filename,td/filename)
        (td/"original.bin").write_bytes(raw);(td/"candidate.bin").write_bytes(packed)
        (td/"edits.json").write_text(json.dumps(edits))
        base.run([sys.executable,"-E","-s","-B","-m","emulator.tools.build"],td)
        startup=json.loads(base.run([sys.executable,"-E","-s","-B",td/"w1_boot_probe.py",
                                    "original.bin","candidate.bin",report["output_sha256"],"edits.json"],td,timeout=420))
        require(startup["identical_results"] is True and startup["sessions"]==8,"startup regression")
        return {"schema":1,"experiment":"W08_W1b0_initializers","modules":modules,"profiles":results,
                "emulator_pin":abi15_gate.PIN,"ghidra_pin":G_PIN,"startup":startup,
                "crc_valid_mutants_rejected":rejected,"standalone_native":False,
                "global_irq_proven":False,"code_data_reachability_proven":False,
                "profile_integration":"report-only, not ordinary Hybrid","image_exported":False,
                "hardware_validated":False,"release_approved":False}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline",type=Path);p.add_argument("--abi15-root",type=Path,required=True)
    p.add_argument("--caller-source",type=Path,required=True);a=p.parse_args(argv)
    try:print(json.dumps(evaluate(base.legacy.load(a.baseline),a.abi15_root,a.caller_source),sort_keys=True,indent=2))
    except (OSError,ValueError,TypeError,RuntimeError,subprocess.TimeoutExpired) as e:
        print("FAIL: "+str(e),file=sys.stderr);return 1
    return 0
if __name__=="__main__":sys.exit(main())
