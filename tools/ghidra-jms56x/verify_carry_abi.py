#!/usr/bin/env python3
"""Verify the observed default/custom carry-return dataflow comparison.
Structural high P-code validation, not full C semantic equivalence.
"""
import argparse
import csv
from pathlib import Path
EXPECTED={"4329":"CA3C","433F":"CA3C","4356":"CA3C","436F":"CA3C","AE7E":"CAA2"}
def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("export",type=Path);o=a.parse_args()
    with (o.export/"audit.tsv").open() as f:rows=list(csv.DictReader(f,delimiter="\t"))
    seen=set()
    for r in rows:
        stage,pc,t=r["stage"],r["call_pc"],r["target"]
        assert stage in ("default","psw") and EXPECTED.get(pc)==t
        assert (stage,pc) not in seen;seen.add((stage,pc))
        assert r["function"]==("jm_shared_carry_caller" if pc=="AE7E" else "jm_carry_caller")
        if stage=="default":assert r["output"]=="none" and int(r["dependent_branches"])==0
        else:assert r["output"]=="register:48:1" and int(r["dependent_branches"])==1
    assert seen=={(s,p) for s in ("default","psw") for p in EXPECTED}
    for stage in ("default","psw"):
        for n in ("jm_carry_caller","jm_shared_carry_caller","jm_zero4_a","jm_zero4_b"):
            c=(o.export/f"{stage}_{n}.c").read_text()
            assert c.startswith("/* ANALYSIS ONLY.") and n in c
    print("CARRY_ABI_DATAFLOW_PASS callers=5 default_dependencies=0 corrected_dependencies=5 variants=8")
if __name__=="__main__":main()
