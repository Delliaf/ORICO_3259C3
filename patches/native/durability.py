"""W04 bounded preservation gate for final packed W2. Research only.

Equal local CPU/bus behavior is NOT evidence of media durability.
The CC8E FIS processing boundary is deliberately not executed.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import build as base

HERE=Path(__file__).resolve().parent
W04_PIN="7054865681ff33fa59e364786c3957a1742c7557"
COUNTS={"cases":67584,"flush_gate":4096,"completion_callback":12288,
        "cc8e_boundary_stops":6144,"error_preservation":32768,
        "wce_report":6144,"wce_parser":4096,"fua_flag":8192,
        "original_steps":754160,"candidate_steps":754160}
# Negative controls modify BOTH inputs to challenge the independent oracle,
# not simply the original-vs-candidate comparison. Never pack these mutants.
MUTATIONS=(
    ("flush_gate_polarity",0xdda4,0x20,0x30),
    ("completion_ready_polarity",0xb8d4,0x30,0x20),
    ("error_preservation_polarity",0xd16d,0x70,0x60),
    ("wce_report_polarity",0x6a0d,0x70,0x60),
    ("wce_parser_polarity",0x0a0f,0x20,0x30),
    ("fua_flag_clear_instead_of_set",0x94b5,0xd2,0xc2),
)

def check_summary(result):
    base.require(all(type(result.get(k)) is int and result[k]==v for k,v in COUNTS.items())
                 and result.get("full_state_bus_match") is True,"W04 preservation gate incomplete")

def gate(raw,packed,emulator_root):
    base.require(base.legacy.sha(raw)==base.legacy.SHA,"W04 baseline hash mismatch")
    base.require(len(packed)==len(raw),"W04 image size mismatch")
    core=emulator_root.resolve()/"emulator/core"
    for name,sha in base.CORE.items():
        data=(core/name).read_bytes()
        base.require(hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==sha,
                     "unpinned emulator core: "+name)
    with tempfile.TemporaryDirectory(prefix="orico-w08-w04-") as directory:
        td=Path(directory)
        original=[];candidate=[]
        for bank,p in enumerate(base.packer.W2):
            o=td/f"original{bank}.bin";n=td/f"candidate{bank}.bin"
            o.write_bytes(raw[p:p+base.LIMIT]);n.write_bytes(packed[p:p+base.LIMIT])
            original.append(o);candidate.append(n)
        exe=td/"w04-guard"
        base.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",core,
                  HERE/"w04_guard.c",core/"cpu.c","-o",exe],td)
        result=json.loads(base.run([exe,*original,*candidate],td))
        check_summary(result)
        negative=[]
        mutant=td/"mutant.bin"
        for name,offset,expected,replacement in MUTATIONS:
            w=bytearray(original[0].read_bytes())
            base.require(w[offset]==expected,"W04 negative control baseline mismatch: "+name)
            w[offset]=replacement;mutant.write_bytes(w)
            p=subprocess.run([str(x) for x in (exe,mutant,original[1],mutant,original[1])],
                             cwd=td,capture_output=True,text=True,timeout=60)
            base.require(p.returncode==1 and "FAIL line " in p.stderr,
                         "W04 independent oracle missed mutant: "+name)
            negative.append(name)
    return {"w04_pin":W04_PIN,"emulator_pin":base.EMU_PIN,**result,
            "negative_controls_rejected":negative,
            "scope":"original-vs-packed bounded local behavior, selector0, IRQ off, explicit synthetic bus",
            "cc8e_executed":False,"physical_durability_proven":False,
            "fua_translation_proven":False,"hardware_validated":False}
