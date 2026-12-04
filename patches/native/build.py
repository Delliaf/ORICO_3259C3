#!/usr/bin/env python3
"""W08.2: compile, qualify and pack the fixed experimental native status module.
No device I/O; no generic native code injection or installation approval.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import builder as legacy
import builder_v2 as packer

START, JOIN, RET, LIMIT = 0xa178, 0xa1cd, 0xa1d0, 0xdf65
ORIGINAL = "da73a31da0b7cef100e0e7ec28cd90087d744b7a15aac40c6b2c227a615e3ebd"
SUFFIX = "1e5a3e78e45dfb5a9f7f8db2bb920b7b46c7cd4d514ee7fb30306e232b268cda"
CCAC = "cb6617629491a9092dab11a5b032833406713e35bcf2895f3c18c27249d9df19"
COMPILED = "23395c8c7a8633547f31b3a0720baf6e44bfa5946a60e2869f456d1f2a414c9e"
EMU_PIN = "1a0fad859299aa00cd626e893e3bfd93f321746b"
CORE = {
    "cpu.c":"7263ca33c415487bb6a9c1593de0e60b853377fc",
    "cpu.h":"bd06e06c389ffe028285e89f74ca04b465cba4ff",
    "w1_cpu.h":"6531553378c6b952ba20e4a86b016140fcd49eb8",
}
require = legacy.require


def run(argv, cwd, stdin=None, timeout=180):
    p = subprocess.run([str(x) for x in argv], cwd=cwd, input=stdin,
                       text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       timeout=timeout)
    if p.returncode:
        # Do not publish simulator traces or original bytes.
        raise RuntimeError(f"{Path(str(argv[0])).name} exit {p.returncode}")
    return p.stdout


def parse_ihx(text):
    """16-bit CODE only; reject overlap, wrap, bad checksum and missing EOF."""
    mem = {}; end = False
    for line in text.splitlines():
        require(not end and re.fullmatch(r":[0-9a-fA-F]+",line), "invalid IHX record")
        r = bytes.fromhex(line[1:])
        require(len(r)>=5 and len(r)==r[0]+5 and sum(r)%256==0,"IHX checksum/length")
        addr = int.from_bytes(r[1:3],"big")
        if r[3]==1:
            require(r[0]==0 and addr==0,"invalid EOF")
            end=True;continue
        require(r[3]==0 and r[0]>0 and addr+r[0]<=65536,"unsupported IHX record")
        for i,v in enumerate(r[4:-1]):
            require(addr+i not in mem,"overlapping IHX data")
            mem[addr+i]=v
    require(end and mem,"missing IHX EOF/data")
    return mem


def encode_ihx(mem):
    def record(a,data):
        r=bytes([len(data),a>>8,a&255,0])+bytes(data)
        return ":"+(r+bytes([-sum(r)&255])).hex().upper()
    return "\n".join(record(a,[mem[a]]) for a in sorted(mem))+"\n:00000001FF\n"


def merge(mem, addr, data):
    require(type(addr) is int and 0<=addr<=addr+len(data)<=65536,"merge range")
    require(not any(a in mem for a in range(addr,addr+len(data))),"merge overlap")
    mem.update((addr+i,b) for i,b in enumerate(data))


def symbol(map_text, name):
    hits = re.findall(r"^\s*(?:C:\s*)?([0-9A-Fa-f]{8})\s+"+re.escape(name)+r"\s",map_text,re.M)
    require(len(hits)==1,"missing/duplicate map symbol "+name)
    return int(hits[0],16)


def check_map(text):
    # SDCC declares an 8-byte register bank, but the naked function has no
    # allocated data, XDATA or stack. Its instruction whitelist independently
    # checks that it never accesses fixed register-bank addresses.
    areas = re.findall(r"^([A-Z][A-Z0-9_]*)\s+([0-9A-Fa-f]{8})\s+([0-9A-Fa-f]{8})\s+=\s+\d+\.\s+bytes",text,re.M)
    live = {k:(int(a,16),int(n,16)) for k,a,n in areas if int(n,16)}
    require(live=={"REG_BANK_0":(0,8),"DSEG":(0,8),"CSEG":(START,JOIN-START)},
            "unexpected linked memory area")
    require(symbol(text,"_w08_status_dispatch")==START,"entry mismatch")
    return live


def check_instructions(code):
    """Decode all linked bytes, including dead paths; only a small ABI-safe ISA subset."""
    require(len(code)==JOIN-START,"replacement span mismatch")
    pc=START; graph={}
    while pc<JOIN:
        op=code[pc-START]
        if op in (0xef,0xed):
            n=1; next_pc=[pc+n]
        elif op==0x7f:
            n=2; next_pc=[pc+n]
        elif op==0x80:
            n=2
            require(pc+n<=JOIN,"truncated SJMP")
            next_pc=[pc+n+int.from_bytes(code[pc-START+1:pc-START+2],"big",signed=True)]
        elif op==0x02:
            n=3
            require(pc+n<=JOIN,"truncated LJMP")
            next_pc=[int.from_bytes(code[pc-START+1:pc-START+3],"big")]
        elif op in (0x20,0x30):
            n=3
            require(pc+n<=JOIN,"truncated bit branch")
            require(code[pc-START+1] in (0x02,0xe0,0xe1,0xe2,0xe3,0xe4,0xe5,0xe6,0xe7),"unexpected bit read")
            next_pc=[pc+n,pc+n+int.from_bytes(code[pc-START+2:pc-START+3],"big",signed=True)]
        else:
            raise ValueError(f"unapproved opcode at {pc:04x}")
        require(pc+n<=JOIN,"truncated instruction")
        graph[pc]=next_pc;pc+=n
    for addr, targets in graph.items():
        for target in targets:
            require(target>addr and (target in graph or target in (JOIN,RET)),"unknown/backward branch")
    visited=set(); work=[START]; exits=set()
    while work:
        pc=work.pop()
        if pc in (JOIN,RET):
            exits.add(pc);continue
        if pc not in visited:
            visited.add(pc);work.extend(graph[pc])
    require(exits=={JOIN,RET},"missing original exit")
    return {"instructions":len(graph),"reachable_instructions":len(visited),
            "exits":[f"{x:04X}" for x in sorted(exits)],
            "new_stack_bytes":0,"new_static_iram_bytes":0,"new_xram_bytes":0}


def compile_status(td):
    version=run(["sdcc","--version"],td).splitlines()[0]
    require("4.5.0 #15242" in version,"unpinned SDCC")
    flags=["sdcc","-mmcs51","--model-small","--std-c11","--opt-code-size"]
    run(flags+["-c",HERE/"status_dispatch.c","-o","status.rel"],td)
    run(["sdcc","-mmcs51","--model-small","--code-loc",hex(START),
         "--code-size",hex(JOIN-START),"--iram-size","0x100","-o","status.ihx","status.rel"],td)
    mem=parse_ihx((td/"status.ihx").read_text())
    require(set(mem)==set(range(START,JOIN)),"unexpected linked CODE addresses")
    code=bytes(mem[i] for i in range(START,JOIN))
    require(legacy.sha(code)==COMPILED,"compiled byte hash changed; requalification required")
    areas=check_map((td/"status.map").read_text())
    return code, {"compiler":version,"sha256":legacy.sha(code),"size":len(code),
                  "areas":areas,**check_instructions(code)}


def verify_original(raw):
    packer.verify(raw)
    windows=[raw[p:p+LIMIT] for p in packer.W2]
    require(windows[0]==windows[1],"W2 copy mismatch")
    for w in windows:
        require(legacy.sha(w[START:JOIN])==ORIGINAL,"original span SHA mismatch")
        require(legacy.sha(w[JOIN:RET+1])==SUFFIX,"original suffix SHA mismatch")
        require(legacy.sha(w[0xccac:0xccca])==CCAC,"CCAC SHA mismatch")
    return windows


def emu_diff(windows, code, emulator_root, td):
    core=emulator_root.resolve()/"emulator/core"
    for name,sha in CORE.items():
        data=(core/name).read_bytes()
        require(hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==sha,
                "unpinned emulator core: "+name)
    for bank,w in enumerate(windows):
        (td/f"w2b{bank}.bin").write_bytes(w)
    (td/"candidate.bin").write_bytes(code)
    run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic",
         "-I",core,HERE/"differential_status.c",core/"cpu.c","-o","status-diff"],td)
    result=json.loads(run([td/"status-diff","w2b0.bin","w2b1.bin","candidate.bin"],td))
    require(result["cases"]==1048576 and result["full_iram_sfr_match"] is True and
            result["original_ccac_executed"] is True,"differential qualification incomplete")
    return {"emulator_pin":EMU_PIN,**result}


def ucsim_diff(original, code, td):
    version=run(["ucsim_51","-v"],td).strip()
    require("0.8.15" in version,"unpinned uCsim")
    run(["sdcc","-mmcs51","--model-small","--std-c11","--code-loc","0x0100",
         "--code-size","0x1000","--iram-size","0x100","-o","probe.ihx",HERE/"ucsim_probe.c"],td)
    base=parse_ihx((td/"probe.ihx").read_text())
    require(max(base)<0x1100,"probe CODE outside reserved range")
    map_text=(td/"probe.map").read_text()
    marker=symbol(map_text,"_marker");cases=symbol(map_text,"_cases")
    done=symbol(map_text,"_probe_done")
    require(cases==marker+1 and marker>=8 and cases+3<0x20,"probe result layout")
    for name,body in (("original",original[START:JOIN]),("compiled",code)):
        mem=dict(base)
        merge(mem,START,body+original[JOIN:RET+1])
        merge(mem,0xccac,original[0xccac:0xccca])
        p=td/(name+".ihx");p.write_text(encode_ihx(mem))
        commands=f"break 0x{done:04x}\nrun\ndump iram 0x{marker:02x} 0x{cases+3:02x}\nquit\n"
        log=run(["ucsim_51","-t","C52","-R","1","-b","-q","-c","-",p],td,commands)
        require(f"Stop at 0x{done:06x}" in log and
                re.search(rf"^0x{marker:02x}\s+a5 00 00 02 00\b",log,re.M),
                "uCsim fixture failed: "+name)
    return {"version":version,"original_cases":131072,"compiled_cases":131072,
            "marker":"A5","scope":"standard 8051 bank0; unchanged CCAC; synthetic XRAM"}


def build(raw, emulator_root):
    require(legacy.sha(raw)==legacy.SHA,"baseline hash")
    windows=verify_original(raw)
    with tempfile.TemporaryDirectory(prefix="orico-w08-native-") as d:
        td=Path(d)
        code, compiler=compile_status(td)
        # Rebuild in independent directory and require identical code and report.
        second=td/"second";second.mkdir()
        require(compile_status(second)==(code,compiler),"non-reproducible target build")
        diff=emu_diff(windows,code,emulator_root,td)
        sim=ucsim_diff(windows[0],code,td)
        # W08 v2 remains fail-closed for arbitrary native manifests. Only this
        # named, fully qualified module is translated into a packing edit.
        # F05 is a contextual finding link, not an asserted F05 fix.
        manifest={"schema":2,"id":"EXP-20261202-w08-status-dispatch",
                  "baseline_sha256":legacy.SHA,"mode":"nas-classic",
                  "status":"experimental-not-approved","edits":[
                  {"finding":"F05","window":"W2","bank":"both","offset":"0xA178",
                   "expected":windows[0][START:JOIN].hex(),"replacement":code.hex()}]}
        image, packed=packer.build(raw,manifest)
        require(all(image[p+START:p+JOIN]==code and
                    image[p+JOIN:p+RET+1]==raw[p+JOIN:p+RET+1] for p in packer.W2),
                "packed module mismatch")
        changed_code=sum(a!=b for a,b in zip(windows[0][START:JOIN],code))
        report={"mode":"nas-native-experimental","module":manifest["id"],
                "status":"experimental-not-approved","hardware_validated":False,
                "release_approved":False,"baseline_sha256":legacy.SHA,
                "output_sha256":packed["output_sha256"],"size":len(image),
                "changed_bytes":packed["changed_bytes"],"changed_code_bytes_per_bank":changed_code,
                "configuration_preserved":packed["configuration_preserved"],
                "outer_crc_count":len(packed["crc_after"]["outer"]),
                "inner_checksum_count":len(packed["crc_after"]["inner"]),
                "compiler":compiler,"reproducible_native_build":True,
                "native_differential":diff,"ucsim":sim,
                "limits":["no proof of all interior entry/indirect call targets",
                          "interrupt timing and silicon MMIO not qualified",
                          "no FLUSH/FUA/cache or durability fix",
                          "not a standalone firmware or device recovery proof"]}
        return image,report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline",type=Path)
    p.add_argument("--emulator-root",type=Path,required=True,help="checkout of pinned emulator source")
    p.add_argument("--experimental-output-dir",type=Path)
    a=p.parse_args()
    try:
        if a.experimental_output_dir is not None:
            dest=a.experimental_output_dir.resolve()
            require(not dest.is_relative_to(HERE.parent.parent),"output must be outside source tree")
            require(not dest.exists(),"output directory already exists")
        image,report=build(legacy.load(a.baseline),a.emulator_root)
        if a.experimental_output_dir is not None:
            dest.mkdir(mode=0o700,exist_ok=False)
            path=dest/"EXPERIMENTAL_NOT_APPROVED.bin"
            with path.open("xb") as f:f.write(image)
            require(legacy.sha(path.read_bytes())==report["output_sha256"],"output readback")
            with (dest/"report.json").open("x",encoding="utf-8") as f:
                json.dump(report,f,indent=2,sort_keys=True)
        print(json.dumps(report,indent=2,sort_keys=True))
    except (OSError,ValueError,TypeError,RuntimeError,subprocess.TimeoutExpired) as e:
        print("FAIL: "+str(e),file=sys.stderr);return 1
    return 0


if __name__=="__main__":
    sys.exit(main())
