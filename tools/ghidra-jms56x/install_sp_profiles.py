#!/usr/bin/env python3
"""Versioned W1/W2 SP alias profiles; do not overwrite existing languages."""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import install

def generate(base,window):
    if window==2:
        files=install.generate(base)
        s=files[install.PREFIX+".sinc"]
        pspec=files[install.PREFIX+".pspec"]
    elif window==1:
        s=base["8051_main.sinc"]
        pspec=base["8051.pspec"]
        # The W1 physical page is not proven either. Use explicit opaque ops.
        s=install.replace_once(s,"define register offset=0x40  size=$(SP_SIZE) [ SP ];",
            "define pcodeop jms_paged_movx_read;\ndefine pcodeop jms_paged_movx_write;\ndefine register offset=0x40  size=$(SP_SIZE) [ SP ];")
        s=install.replace_once(s,"RiX:     @ri       is ri      { ptr:2 = zext(ri); export *[EXTMEM]:1 ptr; }",
            "RiX:     @ri       is ri      { export ri; }")
        s=install.replace_instruction(s,":MOVX  Areg,RiX","ACC = jms_paged_movx_read(RiX);")
        s=install.replace_instruction(s,":MOVX  RiX,Areg","jms_paged_movx_write(RiX,ACC);")
    else: raise ValueError("window must be 1 or 2")
    for table,field,bank in [("Direct","direct","bank"),("Direct2","direct2","bank2")]:
        marker=next(line for line in s.splitlines() if re.match(rf"^{table}:\s+DPH\s+is {bank}=1 & {field}=0x83 ",line))
        s=install.replace_once(s,marker,marker+f"\n{table}: SP is {bank}=1 & {field}=0x81 & SP {{ export SP; }}")
    prefix=f"jms56x_w{window}_sp_experimental"
    variant=f"JMS56x-W{window}-SP-experimental"
    lang=f"8051:BE:16:{variant}"
    ldefs=f'''<?xml version="1.0" encoding="UTF-8"?>
<language_definitions>
  <language processor="8051" endian="big" size="16" variant="{variant}" version="1.0"
      slafile="{prefix}.sla" processorspec="{prefix}.pspec" id="{lang}">
    <description>JMS56x W{window} SP alias correction; unresolved page and hardware map</description>
    <compiler name="Generic 8051 ABI placeholder" spec="8051.cspec" id="default"/>
  </language>
</language_definitions>
'''
    return prefix,lang,{prefix+".sinc":s,prefix+".slaspec":f'@define MCS51 ""\n@include "{prefix}.sinc"\n',
                        prefix+".pspec":pspec,prefix+".ldefs":ldefs}

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("ghidra",type=Path)
    opt=a.parse_args()
    root=opt.ghidra.resolve();d=root/"Ghidra/Processors/8051/data/languages"
    base={}
    for name,digest in install.BASE.items():
        b=(d/name).read_bytes()
        if hashlib.sha256(b).hexdigest()!=digest: raise ValueError("unsupported upstream "+name)
        base[name]=b.decode()
    for window in (1,2):
        prefix,lang,files=generate(base,window)
        for name,data in files.items():
            p=d/name
            if p.exists() and p.read_text()!=data: raise ValueError("conflicting generated profile "+name)
        for name,data in files.items(): (d/name).write_text(data)
        subprocess.run([str(root/"support/sleigh"),str(d/(prefix+".slaspec"))],check=True)
        print("SP_PROFILE_INSTALLED",lang)
    for name,digest in install.BASE.items():
        if hashlib.sha256((d/name).read_bytes()).hexdigest()!=digest: raise ValueError("upstream changed")
if __name__=="__main__":main()
