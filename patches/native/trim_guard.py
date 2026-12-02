"""Bounded W03 regression guard; explicitly retains known unresolved defects."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import build as base

HERE=Path(__file__).resolve().parent
COUNTS={"cases":1664,"parser_pairs":1152,"high_lba_truncation_pairs":352,
        "zero_count_exit_pairs":96,"capability_pairs":512,
        "synthetic_port_oracle_mismatch_pairs":128,"original_steps":144704,"candidate_steps":144704}
MUTATIONS=(("capability_index",0x2067,0x40,0x43),
           ("zero_count_gate",0x30cf,0x70,0x60),
           ("lba_store",0x30e7,0x5e,0x5f))

def check_summary(result):
    base.require(all(type(result.get(k)) is int and result[k]==v for k,v in COUNTS.items())
                 and result.get("full_state_bus_match") is True,"W03 preservation gate incomplete")

def gate(raw,packed,emulator_root):
    base.require(base.legacy.sha(raw)==base.legacy.SHA,"W03 baseline hash")
    base.require(len(raw)==len(packed),"W03 size")
    core=emulator_root.resolve()/"emulator/core"
    for name,sha in base.CORE.items():
        data=(core/name).read_bytes()
        base.require(hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==sha,
                     "unpinned emulator core: "+name)
    with tempfile.TemporaryDirectory(prefix="orico-w08-w03-") as directory:
        td=Path(directory);original=[];candidate=[]
        for bank,p in enumerate(base.packer.W2):
            o=td/f"original{bank}.bin";n=td/f"candidate{bank}.bin"
            o.write_bytes(raw[p:p+base.LIMIT]);n.write_bytes(packed[p:p+base.LIMIT])
            original.append(o);candidate.append(n)
        exe=td/"w03-guard"
        base.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",core,
                  HERE/"w03_guard.c",core/"cpu.c","-o",exe],td)
        result=json.loads(base.run([exe,*original,*candidate],td))
        check_summary(result)
        rejected=[]
        for name,offset,expected,replacement in MUTATIONS:
            w=bytearray(original[0].read_bytes())
            base.require(w[offset]==expected,"W03 negative baseline mismatch")
            w[offset]=replacement
            mutant=td/"mutant.bin";mutant.write_bytes(w)
            p=subprocess.run([str(x) for x in (exe,mutant,original[1],mutant,original[1])],
                             cwd=td,capture_output=True,text=True,timeout=60)
            base.require(p.returncode==1 and "FAIL line " in p.stderr,"W03 oracle missed mutant: "+name)
            rejected.append(name)
    return {**result,"emulator_pin":base.EMU_PIN,"negative_controls_rejected":rejected,
            "known_risks_retained":["F03 high LBA truncation in local parser",
                                    "F02 capability consumers use logical index"],
            "scope":"original-vs-packed parser/consumer fragments, synthetic indices and RAM",
            "capacity_validation_proven":False,"physical_port_isolation_proven":False,
            "unmap_safety_proven":False,"hardware_validated":False}
