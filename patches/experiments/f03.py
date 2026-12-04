"""F03 report-only candidate: reject nonzero ranges with start LBA > 48 bits.

Bounded local error route only. No capacity/end-range or host completion proof.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import re
import build as base
import multi
import identity

HERE=Path(__file__).resolve().parent
START,END=0x308a,0x30d4
ORIGINAL="00f04da8f20bfd35598c58b881f19dad73eca8c54ff9af2694ac030568f29ec4"
COMPILED="9ff1eb2ebbc1ff088e156dada9febd183ccd56a357e1fb4a0d4a659dd2624b44"
CONTEXT=((0x2fc8,0x31d5),(0xccac,0xccca),(0x496c,0x4983))
COUNTS={"cases":525944,"valid_nonzero_pairs":704,"invalid_high_lba_rejected_pairs":524632,
        "exhaustive_high_word_pairs":524280,"zero_count_pairs":96,"capability_pairs":512,
        "synthetic_port_oracle_mismatch_pairs":128,"original_steps":77903304,"candidate_steps":36032784}
MUTATIONS=(("high_byte_0_branch",0x30c5,0x70,0x60),
           ("high_byte_1_branch",0x30c9,0x70,0x60),
           ("error_route",0x30d0,0x82,0x87))
require=base.require

def check_layout(modules):
    for m in modules:
        require(not any(multi.overlaps((m.start,m.end),p) for p in CONTEXT),"F03 context overlaps native")
        require(not any(multi.overlaps((START,END),p) for p in m.protected),"F03 overlaps native dependency")

def compile_once(td):
    version=base.run(["sdcc","--version"],td).splitlines()[0]
    require("4.5.0 #15242" in version,"unpinned SDCC")
    base.run(["sdcc","-mmcs51","--model-small","--std-c11","--opt-code-size","-c",
              HERE/"f03_prefix.c","-o","prefix.rel"],td)
    base.run(["sdcc","-mmcs51","--model-small","--code-loc",hex(START),
              "--code-size",hex(END-START),"--iram-size","0x100","-o","prefix.ihx","prefix.rel"],td)
    mem=base.parse_ihx((td/"prefix.ihx").read_text())
    require(set(mem)==set(range(START,START+71)),"F03 linked CODE range")
    mt=(td/"prefix.map").read_text()
    areas=re.findall(r"^([A-Z][A-Z0-9_]*)\s+([0-9A-Fa-f]{8})\s+([0-9A-Fa-f]{8})\s+=\s+\d+\.\s+bytes",mt,re.M)
    live={k:(int(a,16),int(n,16)) for k,a,n in areas if int(n,16)}
    require(live=={"REG_BANK_0":(0,8),"DSEG":(0,8),"CSEG":(START,71)},"F03 map")
    require(base.symbol(mt,"_w08_unmap_prefix")==START,"F03 entry")
    code=bytes(mem[i] for i in range(START,START+71))+bytes(3)
    require(base.legacy.sha(code)==COMPILED,"F03 candidate byte hash")
    return code,{"compiler":version,"sha256":COMPILED,"linked_size":71,"reserved_size":74,
                 "new_stack_bytes":0,"new_static_iram_bytes":0,"new_xram_bytes":0}

def validate_edit(edit):
    require(type(edit) is dict and set(edit)=={"finding","window","bank","offset","expected","replacement"} and
            edit["finding"]=="F03" and edit["window"]=="W2" and edit["bank"]=="both" and
            edit["offset"]=="0x308A","F03 exact edit required")
    old=bytes.fromhex(edit["expected"]);new=bytes.fromhex(edit["replacement"])
    require(len(old)==len(new)==END-START and base.legacy.sha(old)==ORIGINAL and
            base.legacy.sha(new)==COMPILED,"F03 edit hash")

def prepare(raw,modules):
    check_layout(modules)
    windows=base.verify_original(raw)
    require(all(base.legacy.sha(w[START:END])==ORIGINAL for w in windows),"F03 original span")
    with tempfile.TemporaryDirectory(prefix="orico-w08-f03-compile-") as directory:
        td=Path(directory);a=td/"a";b=td/"b";a.mkdir();b.mkdir()
        code,report=compile_once(a)
        require(compile_once(b)==(code,report),"F03 compiler reproducibility")
    return identity.manifest_edit(START,windows[0][START:END],code,"F03"),report

def summary(result):
    require(result==COUNTS and all(type(v) is int for v in result.values()),"F03 matrix incomplete")

def gate(raw,packed,manifest,emulator_root,compiler):
    require(base.legacy.sha(raw)==base.legacy.SHA,"F03 baseline")
    base.packer.verify(packed)
    core=emulator_root.resolve()/"emulator/core"
    for name,h in base.CORE.items():
        data=(core/name).read_bytes()
        require(hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==h,"unpinned F03 core")
    with tempfile.TemporaryDirectory(prefix="orico-w08-f03-matrix-") as directory:
        td=Path(directory);old=[];new=[]
        for i,p in enumerate(base.packer.W2):
            require(base.legacy.sha(packed[p+START:p+END])==COMPILED,"F03 packed span")
            a=td/f"old{i}.bin";b=td/f"new{i}.bin"
            a.write_bytes(raw[p:p+base.LIMIT]);b.write_bytes(packed[p:p+base.LIMIT]);old.append(a);new.append(b)
        exe=td/"matrix"
        base.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",core,
                  HERE/"f03_matrix.c",core/"cpu.c","-o",exe],td)
        result=json.loads(base.run([exe,*old,*new],td,timeout=180));summary(result)
        rejected=[]
        for name,o,a,b in MUTATIONS:
            # Mutate the F03 replacement within its own edit, then repack from stock.
            edits=[dict(e) for e in manifest["edits"]]
            target=next(e for e in edits if e["finding"]=="F03" and int(e["offset"],16)==START)
            code=bytearray.fromhex(target["replacement"])
            require(code[o-START]==a,"F03 negative expected byte")
            code[o-START]=b;target["replacement"]=code.hex()
            bad,r=base.packer.build(raw,{**manifest,"id":"negative-"+name,"edits":edits})
            require(r["configuration_preserved"] and not r["release_approved"],"F03 negative structure")
            paths=[]
            for i,p in enumerate(base.packer.W2):
                path=td/f"bad{i}.bin";path.write_bytes(bad[p:p+base.LIMIT]);paths.append(path)
            proc=subprocess.run([str(x) for x in (exe,*old,*paths)],cwd=td,capture_output=True,text=True,timeout=180)
            require(proc.returncode==1 and "FAIL line " in proc.stderr,"F03 oracle missed "+name)
            rejected.append(name)
    return {**result,"compiler":compiler,"emulator_pin":base.EMU_PIN,"negative_controls_rejected":rejected,
            "scope":"actual stage-3 dispatcher, original error code 06 and local flags; no real media",
            "local_high_start_lba_rejected":True,"end_lba_overflow_checked":False,
            "capacity_validation_proven":False,"physical_port_isolation_proven":False,
            "host_error_completion_proven":False,"autonomous_next_stage_blocked_proven":False,
            "hardware_validated":False,"release_approved":False}
