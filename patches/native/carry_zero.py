"""SDCC in-place replacements for two independently registered W2 helpers.
Based on Ghidra PR21 86e50be ABI_CONTRACTS, not an atomic hardware snapshot.
"""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import build as base
HERE=Path(__file__).resolve().parent
STARTS=(0xca3c,0xcaa2)
SIZE=34
ORIGINAL="80cc68cf60a6b4003aad7264604abea1c2d6310cc963cd8aea3ea9dfc72a6ced"
COMPILED="0c9b6c767ff9eb9e67dec29a5dd9bdf8c61bb2a5d63cd850b2258c04004b292b"
EXPECTED={"cases":2130048,"returns":2129920,"denied_read_traps":128,
          "zero_returns":160,"reads":2319232,"full_state_match":True,"ordered_bus_match":True}
require=base.require

def compile_carry(td,start):
    require(start in STARTS,"invalid carry entry")
    version=base.run(["sdcc","--version"],td).splitlines()[0]
    require("4.5.0 #15242" in version,"unpinned SDCC")
    base.run(["sdcc","-mmcs51","--model-small","--std-c11","--opt-code-size","-c",
              HERE/"carry_zero.c","-o","carry.rel"],td)
    base.run(["sdcc","-mmcs51","--model-small","--code-loc",hex(start),"--code-size",hex(SIZE),
              "--iram-size","0x100","-o","carry.ihx","carry.rel"],td)
    mem=base.parse_ihx((td/"carry.ihx").read_text())
    require(set(mem)==set(range(start,start+31)),"carry code range")
    code=bytes(mem[i] for i in range(start,start+31))+bytes(3)
    require(base.legacy.sha(code)==COMPILED,"carry compiled hash")
    mt=(td/"carry.map").read_text()
    areas=re.findall(r"^([A-Z][A-Z0-9_]*)\s+([0-9A-Fa-f]{8})\s+([0-9A-Fa-f]{8})\s+=\s+\d+\.\s+bytes",mt,re.M)
    live={k:(int(a,16),int(n,16)) for k,a,n in areas if int(n,16)}
    require(live=={"REG_BANK_0":(0,8),"DSEG":(0,8),"CSEG":(start,31)},"carry map")
    require(base.symbol(mt,"_w08_carry_zero")==start,"carry entry")
    return code,{"compiler":version,"sha256":COMPILED,"linked_size":31,"reserved_size":34,
                 "areas":live,"new_stack_bytes":0,"new_static_iram_bytes":0,"new_xram_bytes":0,
                 "abi":"CY=all zero, R6=0, R7=nonzero, ACC=FF/00, selected DPTR; B preserved",
                 "logical_reads":"4C07..4C0A, stop at first nonzero; no writes"}

def ucsim_diff(original,code,td):
    version=base.run(["ucsim_51","-v"],td).strip()
    require("0.8.15" in version,"unpinned uCsim")
    base.run(["sdcc","-mmcs51","--model-small","--std-c11","--code-loc","0x0100",
              "--code-size","0x1000","--iram-size","0x100","-o","probe.ihx",HERE/"ucsim_carry.c"],td)
    mem=base.parse_ihx((td/"probe.ihx").read_text())
    require(max(mem)<0x1100,"carry fixture CODE outside bounds")
    mt=(td/"probe.map").read_text()
    marker=base.symbol(mt,"_marker");cases=base.symbol(mt,"_cases");done=base.symbol(mt,"_probe_done")
    require(cases==marker+1 and marker>=8 and cases+3<0x20,"carry fixture result layout")
    for name,body in (("original",original),("compiled",code)):
        m=dict(mem);base.merge(m,STARTS[0],body)
        p=td/(name+".ihx");p.write_text(base.encode_ihx(m))
        commands=f"break 0x{done:04x}\nrun\ndump iram 0x{marker:02x} 0x{cases+3:02x}\nquit\n"
        log=base.run(["ucsim_51","-t","C52","-R","1","-b","-q","-c","-",p],td,commands)
        require(f"Stop at 0x{done:06x}" in log and re.search(rf"^0x{marker:02x}\s+a5 10 04 00 00\b",log,re.M),
                "carry uCsim fixture failed: "+name)
    return {"version":version,"original_cases":1040,"compiled_cases":1040,"marker":"A5",
            "scope":"standard 8051 bank0; position-independent linked bytes"}

def packed_diff(windows,modified,emulator_root,td,*,core_pins=None,pin=None):
    core=emulator_root.resolve()/"emulator/core"
    for name,sha in (core_pins or base.CORE).items():
        data=(core/name).read_bytes()
        require(hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==sha,"unpinned carry core")
    for i,(old,new) in enumerate(zip(windows,modified)):
        (td/f"old{i}.bin").write_bytes(old);(td/f"new{i}.bin").write_bytes(new)
    exe=td/"carry-diff"
    base.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",core,
              HERE/"differential_carry.c",core/"cpu.c","-o",exe],td)
    args=[exe,"old0.bin","old1.bin","new0.bin","new1.bin"]
    result=json.loads(base.run(args,td,timeout=120))
    require(all(result.get(k)==v and type(result[k]) is type(v) for k,v in EXPECTED.items()),"carry matrix incomplete")
    # Negative fixture: invert first nonzero branch only in a selected compiled helper.
    # Run on extracted test views, no claim of CRC-valid mutant for this gate.
    start=next((x for x in STARTS if base.legacy.sha(modified[0][x:x+SIZE])==COMPILED),None)
    require(start is not None,"carry gate requires compiled module")
    bad=bytearray(modified[0]);require(bad[start+4]==0x70,"carry negative precondition")
    bad[start+4]=0x60;(td/"bad0.bin").write_bytes(bad)
    p=subprocess.run([str(x) for x in (exe,"old0.bin","old1.bin","bad0.bin","new1.bin")],
                     cwd=td,capture_output=True,text=True,timeout=120)
    require(p.returncode==1 and "FAIL line " in p.stderr,"carry negative missed")
    return {**result,"emulator_pin":pin or base.EMU_PIN,"negative_view_mutation_rejected":True,
            "bank_policy":"both W2 banks; both DPTR selectors; all PSW register banks",
            "hardware_validated":False,"interior_entry_and_irq_proven":False}
