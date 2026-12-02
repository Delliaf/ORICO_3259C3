#!/usr/bin/env python3
"""Versioned 8051 ALU/flag correction on the banked-IRAM execution profile."""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import install
import install_alias_profiles

MACROS="""macro jm_parity() {
    p:1 = ACC ^ (ACC >> 4);
    p = p ^ (p >> 2);
    p = p ^ (p >> 1);
    PSW[0,1] = p & 1;
}
macro jm_add(v,cin) {
    old:1 = ACC;
    rhs:1 = v;
    c:1 = cin;
    wide:2 = zext(old) + zext(rhs) + zext(c);
    lo:1 = (old & 15) + (rhs & 15) + c;
    res:1 = wide:1;
    PSW[7,1] = wide > 255;
    PSW[6,1] = lo > 15;
    PSW[2,1] = (~(old ^ rhs) & (old ^ res) & 0x80) != 0;
    ACC = res;
    jm_parity();
}
macro jm_sub(v,cin) {
    old:1 = ACC;
    rhs:1 = v;
    c:1 = cin;
    wide:2 = zext(rhs) + zext(c);
    lo:1 = (rhs & 15) + c;
    res:1 = old - rhs - c;
    oldwide:2 = zext(old);
    PSW[7,1] = oldwide < wide;
    PSW[6,1] = (old & 15) < lo;
    PSW[2,1] = ((old ^ rhs) & (old ^ res) & 0x80) != 0;
    ACC = res;
    jm_parity();
}
macro resultflags(op1) {
    jm_parity();
}"""
def generate(base,window):
    old,oldlang,files=install_alias_profiles.generate(base,window)
    s=files[old+".sinc"]
    s=install.replace_once(s,"macro resultflags(op1) { # Set N,Z flag for results\n $(N) = op1 s< 0;\n $(Z) = op1 == 0;\n}",MACROS)
    s=install.replace_once(s,"define pcodeop decimal_adjust;","define pcodeop decimal_adjust;\ndefine pcodeop jms_divzero;")
    for op in ("ADD","ADDC","SUBB"):
        for arg in ("BankRn","Direct","Ri","Data"):
            body=f"jm_{'sub' if op=='SUBB' else 'add'}({arg},{'0:1' if op=='ADD' else '$(CY)'});"
            s=install.replace_instruction(s,f":{op} Areg,{arg}",body)
    s=install.replace_instruction(s,":DA Areg","""wide:2 = zext(ACC); c:1 = $(CY);
        if ((ACC & 15) <= 9 && $(AC)==0) goto <jm_da_high>;
        wide = wide + 6;
        <jm_da_high> if (wide <= 255) goto <jm_da_low>;
        c = 1;
        <jm_da_low> wide = wide & 255;
        if ((wide & 0xf0) <= 0x90 && c==0) goto <done>;
        wide = wide + 0x60;
        <done> if (wide <= 255) goto <jm_da_finish>;
        c = 1;
        <jm_da_finish> ACC = wide:1; $(CY)=c; jm_parity();""")
    s=install.replace_instruction(s,":DIV ABreg","""if (B != 0) goto <valid>;
        jms_divzero(); goto inst_next;
        <valid> old:1 = ACC; ACC = old / B; B = old % B;
        $(CY)=0; $(OV)=0; jm_parity();""")
    # POP SP must decrement the old stack pointer before writing the destination.
    s=install.replace_instruction(s,":POP  Direct","val:1 = *[INTMEM]:1 SP; SP = SP - 1; Direct = val; jm_parity();")
    # MOV bit,C must snapshot C before writing D7 itself.
    s=s.replace("BitByteAddr = BitByteAddr & (~(1<<sfrbit)); BitByteAddr = BitByteAddr | ($(CY)<<sfrbit);",
                "saved_c:1 = $(CY); BitByteAddr = (BitByteAddr & (~(1<<sfrbit))) | (saved_c<<sfrbit);")
    # Update parity for straight-line instructions that can change A/PSW.
    # Branches changing direct/bit storage need an update before their branch.
    lines=[]
    for line in s.split("\n"):
        if line.startswith(":DJNZ Direct,"):
            line=line.replace("if (Direct!=0)", "jm_parity(); if (Direct!=0)")
        if line.startswith(":JBC ") and "BitByteAddr = BitByteAddr & ~tmp; goto Rel8;" in line:
            line=line.replace("BitByteAddr = BitByteAddr & ~tmp; goto Rel8;","BitByteAddr = BitByteAddr & ~tmp; jm_parity(); goto Rel8;")
        if line.startswith(":") and "{" in line and "}" in line:
            head,body=line.split("{",1)
            if not any(x in body for x in ("goto ","call ","return","jm_parity();","jm_add(","jm_sub(","jms_paged_movx_")):
                if re.match(r"^:(MOV|MOVC|MOVX|INC|DEC|ANL|ORL|XRL|CLR|CPL|SETB|XCH|XCHD|MUL|RL|RLC|RR|RRC|SWAP)\b",head):
                    line=line.rsplit("}",1)[0]+" jm_parity(); }"
        lines.append(line)
    s="\n".join(lines)
    # W2 selected DPTR read constructors have multi-line control flow.
    if window==2:
        for name in (":MOVC  Areg,ADPTR",":MOVX  Areg,ATDPTR"):
            pattern=r"(^"+re.escape(name)+r"[^\n{]*\{.*?)(\n[ \t]*\})"
            s,count=re.subn(pattern,lambda m:m[1]+"\n        jm_parity();"+m[2],s,flags=re.M|re.S)
            if count!=1: raise ValueError("multi-line parity anchor "+name)
    prefix=f"jms56x_w{window}_alu_experimental"
    variant=f"JMS56x-W{window}-alu-experimental"
    lang=f"8051:BE:16:{variant}"
    out={}
    for name,value in files.items():
        if name.endswith(".sinc"):value=s
        value=value.replace(old,prefix).replace(oldlang,lang)
        if name.endswith(".ldefs"):
            value=value.replace(f'variant="JMS56x-W{window}-alias-experimental"',f'variant="{variant}"')
            value=value.replace("banked IRAM and byte-bit latch candidate (execution profile)","banked IRAM and ALU flag correction (execution profile)")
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
        print("ALU_PROFILE_INSTALLED",lang)
    for name,digest in install.BASE.items():
        if hashlib.sha256((d/name).read_bytes()).hexdigest()!=digest:raise ValueError("upstream changed")
if __name__=="__main__":main()
