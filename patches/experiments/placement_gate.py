"""Actual packed W2 caller and local stack gates, with explicit open IRQ bounds."""
import hashlib
import json
from pathlib import Path
import tempfile
import subprocess
import build as base
import abi15_gate
import f03_capacity
import f03
import carry_zero
import event_scan
HERE=Path(__file__).resolve().parent
G_PIN="bfd18d2ad6416a6e7ba511b3c3ec11e561a7d342"
G_FILE="tools/ghidra-jms56x/native_event_caller.c"
G_BLOB="45c726cb6caa41b0e51e21e2a68f842889a8b5e0"
STACK={"cases":4608,"valid":768,"invalid":3072,"zero":768,
       "valid_extra_byte":768,"peak_delta":3,"peak_absolute":255,
       "denied_capacity_read_traps":768,"full_stack_wrap_counterexamples":128}
require=base.require
def blob(data):return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
def state_rows(path):
    rows=[row.split("\t") for row in path.read_text().splitlines()]
    require(len(rows)==512 and all(len(row)==15 for row in rows),"caller trace shape")
    # Retired instructions are explicitly not part of equality.
    return [row[:5]+row[6:] for row in rows]
def gate(raw,packed,root,ghidra_root,capacity=False):
    require(base.legacy.sha(raw)==base.legacy.SHA,"baseline")
    base.packer.verify(packed)
    source=(ghidra_root.resolve()/G_FILE).read_bytes()
    require(blob(source)==G_BLOB,"Ghidra caller harness pin")
    with tempfile.TemporaryDirectory(prefix="orico-w08-placement-") as directory:
        td=Path(directory);abi15_gate.verify_sources(root.resolve(),td)
        core=td/"emulator/core"
        (td/"caller.c").write_bytes(source)
        base.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",core,
                 td/"caller.c",core/"cpu.c","-o",td/"caller"],td)
        old=[];new=[]
        for i,p in enumerate(base.packer.W2):
            for image,paths,name in ((raw,old,"old"),(packed,new,"new")):
                path=td/f"{name}{i}.bin";path.write_bytes(image[p:p+base.LIMIT]);paths.append(path)
        traces=[]
        for i in range(2):
            a=td/f"old{i}.tsv";b=td/f"new{i}.tsv"
            x=base.run([td/"caller",old[i],a],td);y=base.run([td/"caller",new[i],b],td)
            require("cases=512" in x and "cases=512" in y and "ordered_reads=960 writes=512" in x and
                    "ordered_reads=960 writes=512" in y and state_rows(a)==state_rows(b),"caller result differs")
            traces.append({"bank":i,"original":x.strip(),"candidate":y.strip()})
        # Deliberately corrupt the first DPTR literal of the scan in an extracted
        # view; exact upstream oracle must refuse it. No CRC claim for this mutant.
        bad=bytearray(new[0].read_bytes());bad[event_scan.START+2]^=1
        (td/"bad.bin").write_bytes(bad)
        p=subprocess.run([str(td/"caller"),str(td/"bad.bin"),str(td/"bad.tsv")],
                         cwd=td,capture_output=True,text=True,timeout=60)
        require(p.returncode!=0 and "Assertion" in p.stderr,"caller mutant not rejected")
        stack=None
        if capacity:
            for path in new:
                w=path.read_bytes()
                require(base.legacy.sha(w[f03.START:f03.END])==f03.COMPILED and
                        base.legacy.sha(w[f03_capacity.START:f03_capacity.END])==f03_capacity.COMPILED,"EXP05 exact code required")
            base.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",core,
                      HERE/"f03_stack.c",core/"cpu.c","-o",td/"stack"],td)
            stack=json.loads(base.run([td/"stack",*old,*new],td))
            require(stack==STACK,"stack matrix incomplete")
        return {"emulator_pin":abi15_gate.PIN,"ghidra_pin":G_PIN,"caller_pairs":1024,
                "caller_traces":traces,"state_match_except_steps":True,"caller_negative_view_rejected":True,
                "stack":stack,"known_graph_boundary_evidence":{
                 "source":"PRACTICAL_ABI.md","A178":{"incoming":8,"outgoing":12,"ordinary_function":False},
                 "C685":{"incoming":1,"outgoing":0,"ordinary_function":True},
                 "308A":{"incoming":1,"outgoing":2,"ordinary_function":False},
                 "30D4":{"incoming":4,"outgoing":1,"ordinary_function":False},
                 "interior_entries_in_known_graph":0,"unresolved_indirect_entries_excluded":False},
                "local_stack_sp_values":[111,127,160,224,240,252] if capacity else [],
                "global_stack_headroom_proven":False,"irq_proven":False,"hardware_validated":False}
