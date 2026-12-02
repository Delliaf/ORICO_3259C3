#!/usr/bin/env python3
"""W2 bank-0 analysis-only profile and named bounded compiler conventions.

Never use to execute code that may change PSW bank. Dynamic ALU profile is
the execution reference. Default ABI remains an explicit unknown placeholder.
"""
import argparse
import hashlib
from pathlib import Path
import subprocess
import install
import install_alu_profiles

def entry(name):
    if name.startswith("R"):
        location=f'<addr space="INTMEM" offset="0x{name[1:]}"/>'
        size=1
    else:
        location=f'<register name="{name}"/>'
        size=2 if name=="DPTR" else 1
    return f'<pentry minsize="{size}" maxsize="{size}">{location}</pentry>'

def proto(name,inputs,outputs):
    return f'''<prototype name="{name}" extrapop="-2" stackshift="-2" strategy="register">
      <input>{"".join(map(entry,inputs))}</input>
      <output>{"".join(map(entry,outputs))}</output>
      <unaffected><register name="SP"/></unaffected>
      <localrange><range space="stack" first="0x0" last="0xf"/></localrange>
    </prototype>'''

def generate(base):
    old,oldlang,files=install_alu_profiles.generate(base,2)
    s=files[old+".sinc"]
    s=install.replace_once(s,"define register offset=0x00  size=1 [ R0 R1 R2 R3 R4 R5 R6 R7 ];","define register offset=0x00  size=1 [ R0 R1 R2 R3 R4 R5 R6 R7 ];\ndefine INTMEM offset=0 size=1 [ JM_R0 JM_R1 JM_R2 JM_R3 JM_R4 JM_R5 JM_R6 JM_R7 ];")
    for i in range(8):
        oldsem=f"slot:1 = (PSW & 0x18) + {i}; export *[INTMEM]:1 slot;"
        if s.count(oldsem)!=(2 if i<2 else 1):raise ValueError("bank constructor count")
        s=s.replace(f'BankRn: "R{i}" is rnidx={i} {{ {oldsem} }}',f'BankRn: "R{i}" is rnidx={i} & JM_R{i} {{ export JM_R{i}; }}')
        if i<2:
            s=install.replace_once(s,f'RiX: "@R{i}" is riidx={i} {{ {oldsem} }}',f'RiX: "@R{i}" is riidx={i} & JM_R{i} {{ export JM_R{i}; }}')
    for i in range(2):
        s=install.replace_once(s,f"slot:1 = (PSW & 0x18) + {i}; ptr:1 = *[INTMEM]:1 slot;",f"ptr:1 = *[INTMEM]:1 {i};")
    prefix="jms56x_w2_b0_analysis"
    variant="JMS56x-W2-b0-analysis"
    lang="8051:BE:16:"+variant
    out={name.replace(old,prefix):value.replace(old,prefix).replace(oldlang,lang)
         for name,value in files.items()}
    out[prefix+".sinc"]=s
    out[prefix+".ldefs"]=f'''<?xml version="1.0" encoding="UTF-8"?>
<language_definitions>
 <language processor="8051" endian="big" size="16" variant="{variant}" version="1.0"
   slafile="{prefix}.sla" processorspec="{prefix}.pspec" id="{lang}">
  <description>W2 bank0 bounded analysis ONLY, per-helper ABI</description>
  <compiler name="JMicron bounded bank0 helper ABI (not universal)" spec="{prefix}.cspec" id="default"/>
 </language>
</language_definitions>
'''
    out[prefix+".cspec"]='''<?xml version="1.0" encoding="UTF-8"?>
<compiler_spec>
 <global><range space="CODE"/><range space="INTMEM" first="0x8" last="0xff"/><range space="SFR"/><range space="EXTMEM"/><range space="BITS"/></global>
 <stackpointer register="SP" space="INTMEM" growth="positive"/>
 <default_proto>'''+proto("__jm_unknown",[],[])+'''</default_proto>
 '''+proto("__jm_read_b0",["R3","R2","R1"],["ACC"])+proto("__jm_write_b0",["R3","R2","R1","DPTR","ACC"],[])+proto("__jm_copy_b0",["R3","R4","R5","R6","R7"],[])+'''
</compiler_spec>
'''
    return prefix,lang,out

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("ghidra",type=Path);o=a.parse_args()
    root=o.ghidra.resolve();d=root/"Ghidra/Processors/8051/data/languages"
    base={}
    for name,digest in install.BASE.items():
        b=(d/name).read_bytes()
        if hashlib.sha256(b).hexdigest()!=digest:raise ValueError("unsupported upstream "+name)
        base[name]=b.decode()
    prefix,lang,files=generate(base)
    for name,value in files.items():
        p=d/name
        if p.exists() and p.read_text()!=value:raise ValueError("conflicting generated profile "+name)
    for name,value in files.items():(d/name).write_text(value)
    subprocess.run([str(root/"support/sleigh"),str(d/(prefix+".slaspec"))],check=True)
    print("B0_ANALYSIS_INSTALLED",lang)
if __name__=="__main__":main()
