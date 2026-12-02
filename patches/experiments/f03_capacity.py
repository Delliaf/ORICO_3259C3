"""F03 report-only capacity-table candidate, stable synthetic context.

No physical mapping, table freshness, host transport or autonomous reachability proof.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import re
import build as base
import identity
import multi
import f03

HERE=Path(__file__).resolve().parent
START,END=0x30d4,0x3168
ORIGINAL="71fa24129669cd9fe561a9b2eebf78134bad7b2069228e907a4edb8209d12948"
COMPILED="47bdc92cd9a6f2b679f42da4eb4988d191f2c4818371c3ba56c8a86aca4c8e6c"
COUNTS={"cases":636408,"valid_nonzero_pairs":67328,"invalid_high_lba_rejected_pairs":527096,
        "invalid_context_rejected_pairs":1984,"out_of_capacity_rejected_pairs":36656,
        "zero_count_pairs":2832,"table_read_pairs":103984,"exact_capacity_boundary_pairs":32904,
        "zero_capacity_rejected_pairs":704,"exclusive_end_overflow_rejected_pairs":9536,
        "capability_pairs":512,"synthetic_port_oracle_mismatch_pairs":128,
        "original_steps":92302360,"candidate_steps":69554600}
CONTINUATION={"cases":160,"normal_rejections_reset_stage":64,"injected_stale_continuations":64,
              "valid_continuations":16,"zero_count_completions":16}
MUTATIONS=(("context_gate",0x30d8,0x60,0x70),
           ("table_index",0x30e0,0x43,0x40),
           ("table_stride",0x30e3,0x78,0x77),
           ("add_carry",0x3108,0x35,0x25),
           ("subtract_borrow",0x3116,0x95,0x25),
           ("final_gate",0x312a,0x60,0x70),
           ("error_route",0x312e,0x82,0x87))
require=base.require

def check_layout(modules):
    f03.check_layout(modules)
    for m in modules:
        require(not any(multi.overlaps((START,END),p) for p in m.protected),"F03 end overlaps native dependency")

def compile_once(td):
    version=base.run(["sdcc","--version"],td).splitlines()[0]
    require("4.5.0 #15242" in version,"unpinned SDCC")
    base.run(["sdcc","-mmcs51","--model-small","--std-c11","--opt-code-size","-c",
              HERE/"f03_capacity.c","-o","end.rel"],td)
    base.run(["sdcc","-mmcs51","--model-small","--code-loc",hex(START),
              "--code-size",hex(END-START),"--iram-size","0x100","-o","end.ihx","end.rel"],td)
    mem=base.parse_ihx((td/"end.ihx").read_text())
    require(set(mem)==set(range(START,START+147)),"F03 end linked CODE range")
    mt=(td/"end.map").read_text()
    areas=re.findall(r"^([A-Z][A-Z0-9_]*)\s+([0-9A-Fa-f]{8})\s+([0-9A-Fa-f]{8})\s+=\s+\d+\.\s+bytes",mt,re.M)
    live={k:(int(a,16),int(n,16)) for k,a,n in areas if int(n,16)}
    require(live=={"REG_BANK_0":(0,8),"DSEG":(0,8),"CSEG":(START,147)},"F03 end map")
    require(base.symbol(mt,"_w08_unmap_capacity")==START,"F03 end entry")
    code=bytes(mem[i] for i in range(START,START+147))+bytes(1)
    require(base.legacy.sha(code)==COMPILED,"F03 end candidate byte hash")
    return code,{"compiler":version,"sha256":COMPILED,"linked_size":147,"reserved_size":148,
                 "new_stack_bytes":1,"new_static_iram_bytes":0,"new_xram_bytes":0}

def validate_edit(edit):
    require(type(edit) is dict and set(edit)=={"finding","window","bank","offset","expected","replacement"} and
            edit["finding"]=="F03" and edit["window"]=="W2" and edit["bank"]=="both" and
            edit["offset"]=="0x30D4","F03 end exact edit required")
    old=bytes.fromhex(edit["expected"]);new=bytes.fromhex(edit["replacement"])
    require(len(old)==len(new)==END-START and base.legacy.sha(old)==ORIGINAL and
            base.legacy.sha(new)==COMPILED,"F03 end edit hash")

def prepare(raw,modules):
    check_layout(modules)
    windows=base.verify_original(raw)
    require(all(base.legacy.sha(w[START:END])==ORIGINAL for w in windows),"F03 end original span")
    with tempfile.TemporaryDirectory(prefix="orico-w08-f03-end-compile-") as directory:
        td=Path(directory);a=td/"a";b=td/"b";a.mkdir();b.mkdir()
        code,report=compile_once(a)
        require(compile_once(b)==(code,report),"F03 end compiler reproducibility")
    return identity.manifest_edit(START,windows[0][START:END],code,"F03"),report

def summary(result,expected):
    require(result==expected and all(type(v) is int for v in result.values()),"F03 end matrix incomplete")

def gate(raw,packed,manifest,emulator_root,compiler,prefix_compiler):
    require(base.legacy.sha(raw)==base.legacy.SHA,"F03 end baseline")
    base.packer.verify(packed)
    core=emulator_root.resolve()/"emulator/core"
    for name,h in base.CORE.items():
        data=(core/name).read_bytes()
        require(hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==h,"unpinned F03 core")
    with tempfile.TemporaryDirectory(prefix="orico-w08-f03-end-matrix-") as directory:
        td=Path(directory);old=[];new=[]
        for i,p in enumerate(base.packer.W2):
            require(base.legacy.sha(packed[p+f03.START:p+f03.END])==f03.COMPILED,"F03 prefix packed span")
            require(base.legacy.sha(packed[p+START:p+END])==COMPILED,"F03 end packed span")
            a=td/f"old{i}.bin";b=td/f"new{i}.bin"
            a.write_bytes(raw[p:p+base.LIMIT]);b.write_bytes(packed[p:p+base.LIMIT]);old.append(a);new.append(b)
        exe=td/"matrix";cont=td/"continuation"
        for source,target in (("f03_capacity_matrix.c",exe),("f03_capacity_continuation.c",cont)):
            base.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",core,
                      HERE/source,core/"cpu.c","-o",target],td)
        result=json.loads(base.run([exe,*old,*new],td,timeout=180));summary(result,COUNTS)
        continuation=json.loads(base.run([cont,*new],td));summary(continuation,CONTINUATION)
        rejected=[]
        for start,mutations in ((f03.START,f03.MUTATIONS),(START,MUTATIONS)):
            for name,o,a,b in mutations:
                edits=[dict(e) for e in manifest["edits"]]
                target=next(e for e in edits if e["finding"]=="F03" and int(e["offset"],16)==start)
                code=bytearray.fromhex(target["replacement"])
                require(code[o-start]==a,"F03 end negative expected byte")
                code[o-start]=b;target["replacement"]=code.hex()
                bad,r=base.packer.build(raw,{**manifest,"id":"negative-"+name,"edits":edits})
                require(r["configuration_preserved"] and not r["release_approved"],"F03 negative structure")
                paths=[]
                for i,p in enumerate(base.packer.W2):
                    path=td/f"bad{i}.bin";path.write_bytes(bad[p:p+base.LIMIT]);paths.append(path)
                proc=subprocess.run([str(x) for x in (exe,*old,*paths)],cwd=td,capture_output=True,text=True,timeout=180)
                require(proc.returncode==1 and "FAIL line " in proc.stderr,"F03 end oracle missed "+name)
                rejected.append(f"{start:04x}:{name}")
    return {**result,"compiler":compiler,"prefix_compiler":prefix_compiler,"emulator_pin":base.EMU_PIN,
            "negative_controls_rejected":rejected,"continuation_regression":continuation,
            "scope":"local width and table-count check, stable synthetic buffer/table, selector0, explicit callbacks",
            "local_high_start_lba_rejected":True,"end_lba_overflow_checked":True,
            "normal_initialized_callback_reset_proven":True,"injected_stale_continuation_reachable":None,
            "synthetic_capacity_check_passed":True,"capacity_validation_proven":False,"capacity_table_freshness_proven":False,"physical_port_mapping_proven":False,"physical_port_isolation_proven":False,
            "host_error_completion_proven":False,"autonomous_next_stage_blocked_proven":False,
            "hardware_validated":False,"release_approved":False}
