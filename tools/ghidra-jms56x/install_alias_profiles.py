#!/usr/bin/env python3
"""Separate execution-oriented W1/W2 models of architectural IRAM and bit aliases.
The SFR byte/bit latch convention is a software candidate, not physical MMIO.
"""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import install
import install_sp_profiles

def generate(base,window):
    old,oldlang,files=install_sp_profiles.generate(base,window)
    s=files[old+".sinc"]
    s=install.replace_once(s,'@define BIT_OPS "BIT_ADDRS"','@define BIT_OPS "SHIFTS"')
    # Decode register number as a token, not a detached fixed Ghidra register.
    s=install.replace_once(s,"rn       = (0,2)","rn       = (0,2)\n   rnidx    = (0,2)")
    s=install.replace_once(s,"ri       = (0,0)","ri       = (0,0)\n   riidx    = (0,0)")
    constructors="\n".join(f'BankRn: "R{i}" is rnidx={i} {{ slot:1 = (PSW & 0x18) + {i}; export *[INTMEM]:1 slot; }}' for i in range(8))
    s=install.replace_once(s,"attach variables  ri [ R0 R1 ];","attach variables  ri [ R0 R1 ];\n"+constructors)
    # Replace only instruction operands, not token definitions or other variants.
    s="\n".join(re.sub(r"\brn\b","BankRn",line) if line.startswith(":") else line for line in s.split("\n"))
    s=install.replace_once(s,"Ri:      @ri       is ri      { export *[INTMEM]:1 ri; }",
        '\n'.join(f'Ri: "@R{i}" is riidx={i} {{ slot:1 = (PSW & 0x18) + {i}; ptr:1 = *[INTMEM]:1 slot; export *[INTMEM]:1 ptr; }}' for i in range(2)))
    s=install.replace_once(s,"RiX:     @ri       is ri      { export ri; }",
        '\n'.join(f'RiX: "@R{i}" is riidx={i} {{ slot:1 = (PSW & 0x18) + {i}; export *[INTMEM]:1 slot; }}' for i in range(2)))
    prefix=f"jms56x_w{window}_alias_experimental"
    variant=f"JMS56x-W{window}-alias-experimental"
    lang=f"8051:BE:16:{variant}"
    out={}
    for name,value in files.items():
        if name.endswith(".sinc"): value=s
        value=value.replace(old,prefix).replace(oldlang,lang)
        if name.endswith(".ldefs"):
            value=value.replace(f'variant="JMS56x-W{window}-SP-experimental"',f'variant="{variant}"')
            value=value.replace(f"JMS56x W{window} SP alias correction; unresolved page and hardware map",
                                f"JMS56x W{window} banked IRAM and byte-bit latch candidate (execution profile)")
            value=value.replace("Generic 8051 ABI placeholder","Generic ABI placeholder (Rn storage is not valid for this profile)")
        out[name.replace(old,prefix)]=value
    return prefix,lang,out

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("ghidra",type=Path);o=a.parse_args()
    root=o.ghidra.resolve();d=root/"Ghidra/Processors/8051/data/languages"
    base={}
    for name,digest in install.BASE.items():
        b=(d/name).read_bytes()
        if hashlib.sha256(b).hexdigest()!=digest:raise ValueError("unsupported upstream "+name)
        base[name]=b.decode()
    for window in (1,2):
        prefix,lang,files=generate(base,window)
        for name,value in files.items():
            p=d/name
            if p.exists() and p.read_text()!=value:raise ValueError("conflicting generated profile "+name)
        for name,value in files.items():(d/name).write_text(value)
        subprocess.run([str(root/"support/sleigh"),str(d/(prefix+".slaspec"))],check=True)
        print("ALIAS_PROFILE_INSTALLED",lang)
    for name,digest in install.BASE.items():
        if hashlib.sha256((d/name).read_bytes()).hexdigest()!=digest:raise ValueError("upstream changed")
if __name__=="__main__":main()
