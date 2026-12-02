#!/usr/bin/env python3
"""Inverse of the project's 8051 instruction notation, owner-local text assembly.
Accepts explicit offset + mnemonic or .db data. Not a general assembler or linker.
Uses audit.py opcode grammar, but encodes independently from mnemonic/operands.
Does not access devices, write firmware images, or allow unknown opcodes.
"""
import importlib.util,re
from collections import defaultdict

FIELD=re.compile(r'(?<![A-Za-z0-9])([dbiwlpr])(?![A-Za-z0-9])')

class Assembler:
    def __init__(self,audit_path):
        spec=importlib.util.spec_from_file_location('w1_opcode_grammar',audit_path)
        mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
        self.by_op=defaultdict(list)
        for opcode,template in enumerate(mod.ops):
            if template=='RESERVED':continue
            fields=FIELD.findall(template);parts=[];end=0
            for m in FIELD.finditer(template):
                parts.append(re.escape(template[end:m.start()]))
                f=m.group(1);width=4 if f in 'wlrp' else 2
                parts.append(('#' if f in 'iw' else '')+r'0x([0-9A-F]{'+str(width)+'})');end=m.end()
            parts.append(re.escape(template[end:]));pattern=re.compile(''.join(parts)+r'\Z')
            self.by_op[template.split()[0]].append((opcode,fields,pattern))
    def encode(self,pc,ins):
        choices=[]
        for opcode,fields,pat in self.by_op.get(ins.split()[0],[]):
            m=pat.fullmatch(ins)
            if not m:continue
            vals=[int(s,16) for s in m.groups()]
            if opcode==0x85:vals.reverse()
            size=1+sum(2 if f in 'wl' else 1 for f in fields);raw=bytearray([opcode]);valid=True
            for f,v in zip(fields,vals):
                if f in 'wl':raw.extend(v.to_bytes(2,'big'))
                elif f=='r':
                    off=(v-pc-size)&0xffff
                    if not(off<=127 or off>=0xff80):valid=False;break
                    raw.append(off&255)
                elif f=='p':
                    if (v&0xf800)!=((pc+size)&0xf800) or v&0x700!=((opcode&0xe0)<<3):valid=False;break
                    raw.append(v&255)
                else:raw.append(v)
            if valid:choices.append(bytes(raw))
        if len(choices)!=1:raise ValueError(f'not uniquely encodable at {pc:04X}: {ins} ({len(choices)} choices)')
        return choices[0]
    def assemble(self,lines):
        out=bytearray()
        for line in lines:
            line=line.split(';',1)[0].strip()
            if not line:continue
            addr,ins=line.split(':',1);pc=int(addr,16);ins=ins.strip()
            if pc!=len(out):raise ValueError(f'offset mismatch: {pc:04X} vs {len(out):04X}')
            raw=bytes.fromhex(ins[4:]) if ins.startswith('.db ') else self.encode(pc,ins)
            if not raw:raise ValueError('empty record')
            out.extend(raw)
        return bytes(out)


def verify_cli():
    import argparse,hashlib,json
    from pathlib import Path
    from window1_codec import load_image, BASELINE, BANKS, transform, verify_inner
    p=argparse.ArgumentParser(description='Verify both text assembly banks against the original baseline. No output image.')
    p.add_argument('audit');p.add_argument('baseline');p.add_argument('assembly_dir',type=Path);args=p.parse_args()
    base=load_image(args.baseline)
    if hashlib.sha256(base).hexdigest()!=BASELINE:raise ValueError('baseline SHA mismatch')
    asm=Assembler(args.audit);out=bytearray(base);result=[]
    for i,(off,length) in enumerate(BANKS):
        data=asm.assemble((args.assembly_dir/f'bank{i}_W1_LOCAL.asm').read_text().splitlines())
        if len(data)!=length or not verify_inner(data):raise ValueError(f'bank {i} length or checksum mismatch')
        raw=transform(data)
        if raw!=base[off:off+length]:raise ValueError(f'bank {i} is not original')
        out[off:off+length]=raw
        result.append({'bank':i,'bytes':len(data),'decoded_sha256':hashlib.sha256(data).hexdigest(),'encoded_sha256':hashlib.sha256(raw).hexdigest()})
    if out!=base:raise ValueError('full image mismatch')
    print(json.dumps({'banks':result,'baseline':BASELINE,'full_image_equal':True,'output_image_written':False},indent=2))

if __name__=='__main__':verify_cli()
