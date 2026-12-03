"""Independent C52 fixture on actual decoded W1 bodies, not JMicron MMIO."""
import re
from pathlib import Path
import tempfile
import w1_eval as w1
base=w1.base
require=base.require

def gate(old,new):
    require(len(old)==len(new)==0xae00-4,"W1b0 decoded extent")
    with tempfile.TemporaryDirectory(prefix="orico-w08-ucsim-w1-") as directory:
        td=Path(directory)
        version=base.run(["ucsim_51","-v"],td).strip()
        require("0.8.15" in version,"unpinned uCsim")
        base.run(["sdcc","-mmcs51","--model-small","--std-c11","--code-loc","0x0100",
                  "--code-size","0x1000","--iram-size","0x100","-o","probe.ihx",
                  w1.HERE.parent/"native/ucsim_w1.c"],td)
        mem=base.parse_ihx((td/"probe.ihx").read_text())
        require(min(mem)>=0x100 and max(mem)<0x1100,"fixture code extent")
        mt=(td/"probe.map").read_text()
        marker=base.symbol(mt,"_marker");cases=base.symbol(mt,"_cases");done=base.symbol(mt,"_probe_done")
        require(cases==marker+1 and marker>=8 and cases+3<0x20,"fixture result layout")
        def run(name,code):
            m=dict(mem)
            for _,start,size,*_ in w1.REGISTRY:
                base.merge(m,start,code[start:start+size])
            p=td/(name+".ihx");p.write_text(base.encode_ihx(m))
            commands=f"break 0x{done:04x}\nrun\ndump iram 0x{marker:02x} 0x{cases+3:02x}\nquit\n"
            log=base.run(["ucsim_51","-t","C52","-R","1","-b","-q","-c","-",p],td,commands)
            require(f"Stop at 0x{done:06x}" in log,"uCsim terminal breakpoint")
            row=re.search(rf"^0x{marker:02x}\s+([0-9a-f]{{2}}) ((?:[0-9a-f]{{2}} ?){{4}})\b",log,re.M)
            require(row is not None,"uCsim marker missing")
            return int(row[1],16),int.from_bytes(bytes.fromhex(row[2]),"little")
        require(run("original",old)==run("candidate",new)==(0xa5,768),"W1 uCsim regression")
        rejected=[]
        for name,start,size,*_ in w1.REGISTRY:
            bad=bytearray(new);bad[start+1]^=1
            marker_value,count=run("mutant-"+name,bad)
            require(marker_value==0xe1 and count<768,"uCsim mutant escaped")
            rejected.append(name)
        return {"version":version,"original_cases":768,"candidate_cases":768,
                "negative_view_mutants_rejected":rejected,"scope":"standard C52 bank0, IRQ off, final register/RAM effects",
                "ordered_bus_proven":False,"physical_mmio_proven":False,"hardware_validated":False}
