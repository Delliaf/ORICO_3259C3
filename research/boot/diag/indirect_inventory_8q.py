"""Raw exact-byte index for W2 callback pair (not semantic CFG classification).

Actual execution of selected sites lives in indirect_foreground_8q.py.
"""
import argparse,json
from pathlib import Path
from emulator.tools.w2_bab8 import BASELINE,verify_baseline
from emulator.memory.spi import parse

def positions(code,pattern):
    found=[]
    start=0
    while True:
        off=code.find(pattern,start)
        if off<0:break
        found.append(off)
        start=off+1
    return tuple(found)
def inspect(im):
    signatures={"d2db_setter":"75 68 d2 75 69 db","bb21_setter":"75 68 bb 75 69 21","direct_call_d2db":"12 d2 db","direct_jump_d2db":"02 d2 db"}
    refs=[]
    for bank in (0,1):
        code=im.code(bank,2)
        row={key:[f"{n:04x}" for n in positions(code,bytes.fromhex(value))] for key,value in signatures.items()}
        assert row["d2db_setter"]==["4a48","b8c9","c75d","c787","ce04","dd89"],row
        assert row["bb21_setter"]==["c7ed","d2e5"],row
        assert not row["direct_call_d2db"] and not row["direct_jump_d2db"]
        assert code[0x5ae6:0x5aec]==bytes.fromhex("8a 83 89 82 e4 73")
        assert code[0x7cd0:0x7cdd]==bytes.fromhex("85 68 66 85 69 67 aa 66 a9 67 12 5a e6")
        refs.append(row)
    assert refs[0]==refs[1]
    return {"baseline":BASELINE,"views":2,"raw_exact_matches_per_view":refs[0],"scope":"raw pattern inventory; seven selected setter sites separately qualified in original native execution, not every raw match's ordinary reachability"}
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("archive",type=Path);a=p.parse_args()
    print(json.dumps(inspect(parse(verify_baseline(a.archive))),sort_keys=True,separators=(",",":")))
