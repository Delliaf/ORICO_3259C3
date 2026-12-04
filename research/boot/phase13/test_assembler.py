#!/usr/bin/env python3
"""Exhaustive opcode coverage over deterministic operands/PCs; no device I/O."""
import argparse,json,random
from assemble_w1 import Assembler
from w1_flow import decoder

def main():
    p=argparse.ArgumentParser();p.add_argument('audit');a=p.parse_args();d=decoder(a.audit);asm=Assembler(a.audit);r=random.Random(0x0565);count=0
    for pc in (0,0x7fe,0x7ff,0xfffc):
        buf=bytearray(pc+3)
        for op in range(256):
            if op==0xa5:continue
            for i in range(16):
                buf[pc:pc+3]=bytes((op,r.randrange(256),r.randrange(256)))
                n,ins,t=d(buf,pc)
                if asm.encode(pc,ins)!=buf[pc:pc+n]:raise AssertionError((pc,op,ins))
                count+=1
    negative=0
    for text in ('0001: NOP','0000: RESERVED','0000: SJMP 0x0082','0000: AJMP 0x0800','0000: MOV DPTR,#0x01','0000: .db 0','0000: .db 00\n0002: NOP'):
        try:asm.assemble(text.splitlines())
        except ValueError:negative+=1
        else:raise AssertionError(text)
    print(json.dumps({'all_nonreserved_opcodes':255,'encoding_cases':count,'invalid_inputs_rejected':negative,'shared_opcode_grammar':True,'hardware_validation':False},indent=2))
if __name__=='__main__':main()
