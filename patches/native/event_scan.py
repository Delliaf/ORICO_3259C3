"""Pinned second W2 C/ASM module; only bounded logical scan equivalence."""
from pathlib import Path
import json
import re
import build as base

START, END = 0xc685, 0xc6ac
ORIGINAL = "8d87487da0914832826a33ee9a19b442ebec207e21238a833f4598402236fe64"
COMPILED = "e11917639948f6b46db153236df981bc2e357ae1ce7567ef00d00f7d74b0bf3b"
HERE = Path(__file__).resolve().parent
require = base.require


def check_instructions(code):
    """All linked instructions, no hidden memory/stack use or external jumps."""
    require(len(code)==END-START,"scan span size")
    graph={}; pc=START; rets=set()
    while pc<END:
        i=pc-START;op=code[i]
        if op==0x90:
            n=3;require(code[i+1:i+3]==b"\x4b\x00","unexpected scan DPTR literal")
        elif op in (0xe0,0xa3,0x22):
            n=1
        elif op==0xe5:
            n=2;require(code[i+1:i+2]==b"\xe0","unexpected direct read")
        elif op==0x7f:
            n=2;require(code[i+1:i+2] in tuple(bytes([x]) for x in (0,1,2,3,255)),"unexpected R7 value")
        elif op==0x60:
            n=2
        else:
            raise ValueError(f"unapproved scan opcode at {pc:04x}")
        require(pc+n<=END,"truncated scan instruction")
        if op==0x22:
            rets.add(pc);targets=[]
        elif op==0x60:
            targets=[pc+n,pc+n+int.from_bytes(code[i+1:i+2],"big",signed=True)]
        else:
            targets=[pc+n]
        graph[pc]=targets;pc+=n
    for pc,targets in graph.items():
        require(all(t>pc and t in graph for t in targets),"unknown/backward scan target")
    work=[START];visited=set()
    while work:
        pc=work.pop()
        if pc not in visited:
            visited.add(pc);work.extend(graph[pc])
    require(visited==set(graph) and len(rets)==5,"scan CFG unexpected")
    return {"instructions":len(graph),"returns":len(rets),"new_stack_bytes":0,
            "new_static_iram_bytes":0,"new_xram_bytes":0,
            "logical_reads":"4B00..4B03, ordered, stop at first nonzero; no writes"}


def compile_scan(td):
    version=base.run(["sdcc","--version"],td).splitlines()[0]
    require("4.5.0 #15242" in version,"unpinned SDCC")
    flags=["sdcc","-mmcs51","--model-small","--std-c11","--opt-code-size"]
    base.run(flags+["-c",HERE/"event_scan.c","-o","scan.rel"],td)
    base.run(["sdcc","-mmcs51","--model-small","--code-loc",hex(START),
              "--code-size",hex(END-START),"--iram-size","0x100","-o","scan.ihx","scan.rel"],td)
    mem=base.parse_ihx((td/"scan.ihx").read_text())
    require(set(mem)==set(range(START,END)),"scan linked CODE outside span")
    code=bytes(mem[i] for i in range(START,END))
    require(base.legacy.sha(code)==COMPILED,"compiled scan hash changed")
    map_text=(td/"scan.map").read_text()
    areas=re.findall(r"^([A-Z][A-Z0-9_]*)\s+([0-9A-Fa-f]{8})\s+([0-9A-Fa-f]{8})\s+=\s+\d+\.\s+bytes",map_text,re.M)
    live={k:(int(a,16),int(n,16)) for k,a,n in areas if int(n,16)}
    require(live=={"REG_BANK_0":(0,8),"DSEG":(0,8),"CSEG":(START,END-START)},"scan map mismatch")
    require(base.symbol(map_text,"_w08_event_scan")==START,"scan entry mismatch")
    return code,{"compiler":version,"sha256":COMPILED,"size":len(code),"areas":live,**check_instructions(code)}


def ucsim_diff(original, code, td):
    version=base.run(["ucsim_51","-v"],td).strip()
    require("0.8.15" in version,"unpinned uCsim")
    base.run(["sdcc","-mmcs51","--model-small","--std-c11","--code-loc","0x0100",
              "--code-size","0x1000","--iram-size","0x100","-o","probe.ihx",HERE/"ucsim_scan.c"],td)
    mem=base.parse_ihx((td/"probe.ihx").read_text())
    require(max(mem)<0x1100,"scan fixture CODE outside bounds")
    mt=(td/"probe.map").read_text()
    marker=base.symbol(mt,"_marker");cases=base.symbol(mt,"_cases");done=base.symbol(mt,"_probe_done")
    require(cases==marker+1 and marker>=8 and cases+3<0x20,"scan fixture result layout")
    for name,body in (("original",original[START:END]),("compiled",code)):
        m=dict(mem);base.merge(m,START,body)
        p=td/(name+".ihx");p.write_text(base.encode_ihx(m))
        commands=f"break 0x{done:04x}\nrun\ndump iram 0x{marker:02x} 0x{cases+3:02x}\nquit\n"
        log=base.run(["ucsim_51","-t","C52","-R","1","-b","-q","-c","-",p],td,commands)
        require(f"Stop at 0x{done:06x}" in log and re.search(rf"^0x{marker:02x}\s+a5 00 04 01 00\b",log,re.M),
                "scan uCsim fixture failed: "+name)
    return {"version":version,"original_cases":66560,"compiled_cases":66560,"marker":"A5",
            "scope":"standard 8051 bank0; selected synthetic XRAM patterns"}


def packed_diff(windows, modified, emulator_root, td):
    import hashlib
    core=emulator_root.resolve()/"emulator/core"
    for name,sha in base.CORE.items():
        data=(core/name).read_bytes()
        require(hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==sha,"unpinned emulator core: "+name)
    for bank,(original,new) in enumerate(zip(windows,modified)):
        (td/f"original{bank}.bin").write_bytes(original)
        (td/f"packed{bank}.bin").write_bytes(new)
    base.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-I",core,
              HERE/"differential_scan.c",core/"cpu.c","-o","scan-diff"],td)
    result=json.loads(base.run([td/"scan-diff","original0.bin","original1.bin","packed0.bin","packed1.bin"],td))
    require(result["cases"]==1065024 and result["returns"]==1064960 and result["denied_read_traps"]==64
            and result["composed_status_calls"]==532480 and result["full_state_match"] is True
            and result["ordered_bus_match"] is True,"scan differential qualification incomplete")
    return {"emulator_pin":base.EMU_PIN,**result,
            "scan_selectors":[0,1],"composed_status_selector":0,
            "fault_comparison":"same reason/address/state/read prefix; fault PC may differ"}
