#!/usr/bin/env python3
"""Build a separate, explicit W2 MOVX page hypothesis, never the default profile."""
import argparse
import hashlib
from pathlib import Path
import subprocess
import install

# Register aliases do not share the SFR backing space in the inherited model.
# Exclude those and PSW/ACC/B/SP until their alias semantics have separate tests.
EXCLUDED={0x81,0x82,0x83,0x84,0x85,0x86,0xd0,0xe0,0xf0}
def valid_sfr(value):
    return type(value) is int and 0x80<=value<=0xff and value not in EXCLUDED

def generate(base,sfr):
    if not valid_sfr(sfr): raise ValueError("candidate must be a non-aliased SFR in 0x80..0xff")
    suffix=f"{sfr:02x}"
    prefix=install.PREFIX
    new_prefix=f"jms56x_w2_page_{suffix}_hypothesis"
    new_lang=f"8051:BE:16:JMS56x-W2-page{suffix.upper()}-hypothesis"
    out={}
    for name,data in install.generate(base).items():
        data=data.replace(prefix,new_prefix).replace(install.LANG,new_lang)
        if name.endswith(".ldefs"):
            data=data.replace('variant="JMS56x-W2-experimental"',f'variant="JMS56x-W2-page{suffix.upper()}-hypothesis"')
            data=data.replace("JMS56x W2 fixed-pair DPTR candidate (research only)",f"JMS56x W2 page SFR 0x{suffix} HYPOTHESIS (not silicon evidence)")
        if name.endswith(".sinc"):
            ptr=f"page_addr:1 = 0x{suffix}; page:1 = *[SFR]:1 page_addr; addr:2 = (zext(page) << 8) | zext(RiX); "
            data=install.replace_once(data,"ACC = jms_paged_movx_read(RiX);",ptr+"ACC = *[EXTMEM]:1 addr;")
            data=install.replace_once(data,"jms_paged_movx_write(RiX,ACC);",ptr+"*[EXTMEM]:1 addr = ACC;")
        out[name.replace(prefix,new_prefix)]=data
    return new_prefix,new_lang,out

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("ghidra",type=Path)
    a.add_argument("--sfr",required=True,type=lambda x:int(x,0))
    a.add_argument("--ack-hypothesis",action="store_true",required=True,
                   help="acknowledge candidate only, not real hardware behavior")
    o=a.parse_args()
    root=o.ghidra.resolve()
    d=root/"Ghidra/Processors/8051/data/languages"
    base={}
    for name,digest in install.BASE.items():
        b=(d/name).read_bytes()
        if hashlib.sha256(b).hexdigest()!=digest: raise ValueError("unsupported upstream "+name)
        base[name]=b.decode()
    prefix,lang,files=generate(base,o.sfr)
    for name,data in files.items():
        p=d/name
        if p.exists() and p.read_text()!=data: raise ValueError("conflicting generated profile "+name)
    for name,data in files.items(): (d/name).write_text(data)
    subprocess.run([str(root/"support/sleigh"),str(d/(prefix+".slaspec"))],check=True)
    for name,digest in install.BASE.items():
        if hashlib.sha256((d/name).read_bytes()).hexdigest()!=digest: raise ValueError("upstream changed")
    print("MOVX_HYPOTHESIS_INSTALLED",lang)
if __name__=="__main__": main()
