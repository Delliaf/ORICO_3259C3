"""Exact-literal W2 MOV DPTR,#0x7058 references; NOT an alias-complete CFG scan.

Reports only raw pattern matches, qualified by adjacent opcode sequences in
the verified original image. Other indirect, paged, dynamic DPTR/MOVX paths
or MMIO-updated bits are not excluded.
"""
import argparse,json
from pathlib import Path
from emulator.tools.w2_bab8 import verify_baseline,BASELINE
from emulator.memory.spi import parse

SITES={0x0d7c:"read",0x7c8f:"read",0x8628:"read",
       0x9210:"read",0x9226:"read",0x9243:"read",
       0xc88a:"read-modify-write"}
PREFIX=bytes.fromhex("90 70 58 e0")
RMW=bytes.fromhex("90 70 58 e0 44 04 f0 22")
def index(code):
    result=[];i=0
    while True:
        i=code.find(PREFIX,i)
        if i<0:break
        result.append(i);i+=1
    assert result==sorted(SITES),(result,sorted(SITES))
    for pos in result:
        if pos==0xc88a:assert code[pos:pos+len(RMW)]==RMW
        else:assert code[pos:pos+4]==PREFIX
    return [{"pc":f"{n:04x}","kind":SITES[n]} for n in result]
def run(im):
    x=[index(im.code(b,2)) for b in (0,1)]
    assert x[0]==x[1]
    return dict(baseline=BASELINE,views=2,exact_literal_reference_count_per_view=len(x[0]),
                direct_literal_read_count_per_view=6,
                direct_literal_rmw_count_per_view=1,
                exact_direct_literal_rmw_pc="c88a",
                sites=x[0],hardware_validated=False,
                scope="exact MOV DPTR,#7058 + MOVX A,@DPTR pattern only, NOT full DPTR alias/IRQ/hardware writer inventory")
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("archive",type=Path)
    p.add_argument("--wrong-double-writer-oracle",action="store_true")
    args=p.parse_args()
    j=run(parse(verify_baseline(args.archive)))
    if args.wrong_double_writer_oracle:
        assert j["direct_literal_rmw_count_per_view"]==2,"wrong second literal writer"
    print(json.dumps(j,sort_keys=True,separators=(",",":")))
