#!/usr/bin/env python3
"""Generate a separate W2 candidate language from pinned Ghidra 12.2."""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import xml.etree.ElementTree as ET

BASE = {
    "8051_main.sinc": "a514b25d08b85893c9fd96ead444eff856b201d98e0fd62ecf57e4387fd1a009",
    "8051.slaspec": "f889919e669165f1f406c6325ec944abc6d0cb8bda1ee2556ae54b7f87d7647a",
    "8051.pspec": "99503e35036d7e7db5c969e8b64339f981c5351d2ddbfc7d34d99a22bd310c0f",
    "8051.cspec": "a185e3337ebbea44246f0814ebebe4bc4dd510c7b0757cfd3156cf5eea1b9b1c",
}
PREFIX = "jms56x_w2_experimental"
LANG = "8051:BE:16:JMS56x-W2-experimental"

def replace_once(s, old, new):
    if s.count(old) != 1:
        raise ValueError(f"expected exactly one anchor: {old!r}")
    return s.replace(old, new, 1)

def replace_instruction(s, prefix, body):
    pattern = r"^" + re.escape(prefix) + r"[^\n{]*\{[^\n]*\}"
    s, count = re.subn(pattern, lambda m: m[0].split("{", 1)[0] + "{ " + body + " }", s, flags=re.M)
    if count != 1:
        raise ValueError(f"expected one instruction: {prefix!r}; got {count}")
    return s

def generate(base):
    s = base["8051_main.sinc"]
    s = replace_once(s, "define register offset=0x40  size=$(SP_SIZE) [ SP ];",
        """# JMS56x W2 research hypothesis, not a physical SFR specification.
define register offset=0x84 size=2 [ JM_DPTR1 ];
define register offset=0x84 size=1 [ JM_DP1H JM_DP1L ];
define register offset=0x86 size=1 [ JM_DPSEL ];
define pcodeop jms_unknown_dps;
define pcodeop jms_paged_movx_read;
define pcodeop jms_paged_movx_write;
define register offset=0x40  size=$(SP_SIZE) [ SP ];""")
    for table, field, bank in [("Direct", "direct", "bank"), ("Direct2", "direct2", "bank2")]:
        marker = next(line for line in s.splitlines() if re.match(rf"^{table}:\s+DPH\s+is {bank}=1 & {field}=0x83 ", line))
        extra = "\n".join(f"{table}: {reg} is {bank}=1 & {field}=0x{addr:02x} & {reg} {{ export {reg}; }}" for addr,reg in [(0x84,"JM_DP1L"),(0x85,"JM_DP1H"),(0x86,"JM_DPSEL")])
        s = replace_once(s, marker, marker + "\n" + extra)
    old = "RiX:     @ri       is ri      { ptr:2 = zext(ri); export *[EXTMEM]:1 ptr; }"
    s = replace_once(s, old, "RiX:     @ri       is ri      { export ri; }")
    s = replace_instruction(s, ":MOV DPTRreg,Data16", """
        if (JM_DPSEL == 0) goto <pair0>;
        if (JM_DPSEL == 1) goto <pair1>;
        jms_unknown_dps(JM_DPSEL);
        goto <done>;
        <pair0> DPTR = Data16; goto <done>;
        <pair1> JM_DPTR1 = Data16;
        <done>
    """)
    s = replace_instruction(s, ":INC DPTRreg", """
        if (JM_DPSEL == 0) goto <pair0>;
        if (JM_DPSEL == 1) goto <pair1>;
        jms_unknown_dps(JM_DPSEL); goto <done>;
        <pair0> DPTR = DPTR + 1; goto <done>;
        <pair1> JM_DPTR1 = JM_DPTR1 + 1;
        <done>
    """)
    s = replace_instruction(s, ":MOVX  Areg,ATDPTR", """
        if (JM_DPSEL == 0) goto <pair0>;
        if (JM_DPSEL == 1) goto <pair1>;
        ACC = jms_unknown_dps(JM_DPSEL); goto <done>;
        <pair0> ACC = *[EXTMEM]:1 DPTR; goto <done>;
        <pair1> ACC = *[EXTMEM]:1 JM_DPTR1;
        <done>
    """)
    s = replace_instruction(s, ":MOVX  ATDPTR,Areg", """
        if (JM_DPSEL == 0) goto <pair0>;
        if (JM_DPSEL == 1) goto <pair1>;
        jms_unknown_dps(JM_DPSEL); goto <done>;
        <pair0> *[EXTMEM]:1 DPTR = ACC; goto <done>;
        <pair1> *[EXTMEM]:1 JM_DPTR1 = ACC;
        <done>
    """)
    s = replace_instruction(s, ":MOVC  Areg,ADPTR", """
        if (JM_DPSEL == 0) goto <pair0>;
        if (JM_DPSEL == 1) goto <pair1>;
        ACC = jms_unknown_dps(JM_DPSEL); goto <done>;
        <pair0> ptr0:2 = DPTR + zext(ACC); ACC = *[CODE]:1 ptr0; goto <done>;
        <pair1> ptr1:2 = JM_DPTR1 + zext(ACC); ACC = *[CODE]:1 ptr1;
        <done>
    """)
    s = replace_instruction(s, ":JMP ADPTR", """
        if (JM_DPSEL == 0) goto <pair0>;
        if (JM_DPSEL == 1) goto <pair1>;
        unknown_target:2 = jms_unknown_dps(JM_DPSEL); goto [unknown_target];
        <pair0> ptr0:2 = DPTR + zext(ACC); goto [ptr0];
        <pair1> ptr1:2 = JM_DPTR1 + zext(ACC); goto [ptr1];
    """)
    s = replace_instruction(s, ":MOVX  Areg,RiX", "ACC = jms_paged_movx_read(RiX);")
    s = replace_instruction(s, ":MOVX  RiX,Areg", "jms_paged_movx_write(RiX,ACC);")
    p = ET.fromstring(base["8051.pspec"])
    symbols = p.find("default_symbols")
    for sym in list(symbols):
        address = sym.attrib.get("address", "")
        if address.startswith("SFR:") or (address.startswith("BITS:") and int(address.split(":")[1],16)>=0x80):
            symbols.remove(sym)
    for address,name in [(0x81,"SP"),(0x82,"DPL"),(0x83,"DPH"),(0x84,"JM_DP1L_CANDIDATE"),(0x85,"JM_DP1H_CANDIDATE"),(0x86,"JM_DPSEL_CANDIDATE"),(0xd0,"PSW"),(0xe0,"ACC"),(0xf0,"B")]:
        ET.SubElement(symbols,"symbol",name=name,address=f"SFR:{address:02x}")
    ET.indent(p)
    pspec = '<?xml version="1.0" encoding="UTF-8"?>\n'+ET.tostring(p,encoding="unicode")+"\n"
    ldefs = f"""<?xml version="1.0" encoding="UTF-8"?>
<language_definitions>
  <language processor="8051" endian="big" size="16" variant="JMS56x-W2-experimental" version="1.0"
      slafile="{PREFIX}.sla" processorspec="{PREFIX}.pspec" id="{LANG}">
    <description>JMS56x W2 fixed-pair DPTR candidate (research only)</description>
    <compiler name="Generic 8051 ABI placeholder" spec="8051.cspec" id="default"/>
  </language>
</language_definitions>
"""
    return {f"{PREFIX}.sinc":s, f"{PREFIX}.slaspec":f'@define MCS51 ""\n@include "{PREFIX}.sinc"\n', f"{PREFIX}.pspec":pspec, f"{PREFIX}.ldefs":ldefs}

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("ghidra",type=Path)
    opt=a.parse_args()
    root=opt.ghidra.resolve()
    d=root/"Ghidra/Processors/8051/data/languages"
    base={}
    for name,expected in BASE.items():
        data=(d/name).read_bytes()
        if hashlib.sha256(data).hexdigest()!=expected:
            raise SystemExit(f"Unsupported upstream file: {name}")
        base[name]=data.decode()
    generated=generate(base)
    for name,data in generated.items():
        target=d/name
        if target.exists() and target.read_text()!=data:
            raise SystemExit(f"Conflict: {target}; use a fresh Ghidra copy")
    for name,data in generated.items():
        (d/name).write_text(data)
    subprocess.run([str(root/"support/sleigh"),str(d/f"{PREFIX}.slaspec")],check=True)
    for name,expected in BASE.items():
        assert hashlib.sha256((d/name).read_bytes()).hexdigest()==expected
    print("INSTALLED", LANG)

if __name__=="__main__":
    main()
