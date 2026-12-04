#!/usr/bin/env python3
"""Independent oracle for W1b0 short original startup-call state.
Trace outputs and derived contract JSON stay owner-local.
A sampled contract is not a universal ABI or proof of interrupt stack budget.
"""
import argparse
import hashlib
import json
from pathlib import Path
from itertools import product

SHA="1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac"
SLOTS=(0xe7d9,0xe7da,0xe7db,0xe7dc,0xe7dd,0xe7de,0xe792,0xe793,0xf69d,0xf69f,0xe7c2,0xe7c3,0xf800,0xf900)
SEEDS=(0,1,0x35,0x55,0x80,0xaa,0xfe,0xff)
STACKS=(0x3f,0x5f,0x7f,0xef)
CALLS=(0x93a5,0x93ab,0x93ae,0x93b1,0x93b4,0x93a5)
TARGETS=(0xa5d4,0xacd0,0xa999,0xad85,0xad8c,0xa5d4)
STEPS=(24,8,14,5,5,50)
ACC=(0xa0,0xf1,0x8d,0x0f,0x07,0)
DPTR=(0xe7da,0xe793,0xe7c3,0xf800,0xf900,0xada0)
ROOT=((0xe7dd,0xe7),(0xe7de,0xd9),(0xe7db,0xe7),(0xe7dc,0xd9),(0xe7d9,0xad),(0xe7da,0xa0))
WRITES=(ROOT,((0xe792,0xab),(0xe793,0xf1)),((0xf69d,0x32),(0xf69f,0xfa),(0xe7c2,0xaa),(0xe7c3,0x8d)),((0xf800,0x0f),),((0xf900,7),),ROOT)
READS=tuple((a,dict(ROOT)[a]) for a in (0xe7db,0xe7dc,0xe7d9,0xe7da))
def need(ok,msg):
    if not ok:raise ValueError(msg)
def verify(code,trace):
    need(len(code)==44540 and hashlib.sha256(code).hexdigest()==SHA,"baseline")
    for pc,t in zip(CALLS,TARGETS):
        need(code[pc:pc+3]==bytes([0x12,t>>8,t&255]),"call")
    need(code[0x93eb]==0x73 and code[0xada0]==0x22,"dispatcher JMP/RET")
    rows=trace.read_text().splitlines();need(len(rows)==768,"row count")
    for row,(mode,bank,stack,seed) in zip(rows,product(range(6),range(4),range(4),range(8))):
        x=row.split("\t");need(len(x)==16 and list(map(int,x[:4]))==[mode,bank,stack,seed],"fixture")
        v=SEEDS[seed];sp=STACKS[stack];loop=mode==5
        pc=0x93c3 if loop else CALLS[mode]+3
        psw=(v&0xe6)|(bank*8)|(ACC[mode].bit_count()&1)
        ie=0x85 if loop or seed&1 else 5
        need([int(x[4],16),int(x[5]),*[int(y,16) for y in x[6:13]]]==[pc,STEPS[mode],ACC[mode],v^0x53,psw,sp,DPTR[mode],ie,sp+2],"register/stack state")
        ram=bytearray((i*17+v)&255 for i in range(256))
        ram[sp+1]=pc&255;ram[sp+2]=pc>>8
        if mode in (0,5):
            ram[bank*8+6]=0xad if loop else 0xe7
            ram[bank*8+7]=0xd9
            ram[0x2c:0x2e]=bytes([0xe7,0xd9])
        need(bytes.fromhex(x[13])==ram,"full IRAM")
        mem={a:(i*29+v)&255 for i,a in enumerate(SLOTS)}
        for a,b in WRITES[mode]:mem[a]=b
        need(bytes.fromhex(x[14])==bytes(mem[a] for a in SLOTS),"XDATA state")
        events="".join(f"W{a:04X}:{b:02X}," for a,b in WRITES[mode])
        if loop:events+="".join(f"R{a:04X}:{b:02X}," for a,b in READS)
        need(x[15]==events,"ordered bus trace")
    return {"scope":"W1b0 exact original, bounded seed/bank/stack fixtures, flat model, no IRQ or physical mapping; no semantic return established","baseline":SHA,"trace_sha256":hashlib.sha256(trace.read_bytes()).hexdigest(),"cases":len(rows),"contracts":[{"entry":f"{t:04X}","actual_call":f"{pc:04X}","scenarios":128,"steps_including_call":STEPS[i],"entry_sp_tested":list(STACKS),"register_banks":[0,1,2,3],"peak_sp_delta":2,"net_sp_delta":0,"exit_ACC":ACC[i],"exit_DPTR":DPTR[i],"B_preserved":True,"PSW_except_parity_preserved":True,"IE_preserved":i!=5,"semantic_return":None,"logical_xdata_writes":WRITES[i],"logical_xdata_reads":READS if i==5 else [],"iram_effects":"entry bank R6/R7 and 2C:2D, popped return frame" if i in (0,5) else "popped return frame only","kind":"initializer then explicit entry into root-only dispatcher" if i==5 else "ordinary original LCALL/RET"} for i,(pc,t) in enumerate(zip(CALLS,TARGETS))]}
def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("code",type=Path);a.add_argument("native",type=Path);a.add_argument("ghidra",type=Path);a.add_argument("out",type=Path);o=a.parse_args()
    need(o.native.read_bytes()==o.ghidra.read_bytes(),"engines disagree")
    report=verify(o.code.read_bytes(),o.native)
    with o.out.open("x") as f:json.dump(report,f,indent=2,sort_keys=True);f.write("\n")
    print("W1_STARTUP_CONTRACT_PASS cases=768 initializers=5 root_turns=128 full_iram=true ordered_bus=true")
if __name__=="__main__":main()
