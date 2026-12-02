#!/usr/bin/env python3
"""Synthetic read-before-write / preservation regression for ABI inventory."""
from abi_contracts import micro,inventory,preserve
import pcode_flow as p
from leaf_returns import Leaves

A=("register",11,1);B=("register",10,1);PSW=("register",72,1);SP=("register",64,1)
D=("register",130,2);D1=("register",132,2);DPS=("register",134,1)
RAM=("INTMEM",3,1);RAM2=("INTMEM",4,1);U=("unique",0,1)
V=lambda x:("const",x,1)
S={1:"INTMEM",2:"EXTMEM",3:"CODE"}
TRACK={("register",11),("register",10),("INTMEM",3),("INTMEM",4)}
def main():
    code=bytes(256);checks=0
    def check(v):
        nonlocal checks
        assert v;checks+=1
    s={}
    # Read before write, versus a read of a locally defined value.
    after,defs,reads,writes=micro([("COPY",A,[B]),("COPY",B,[A])],s,set(),S,code,TRACK)
    check(reads=={("register",10)});check(writes==defs=={("register",10),("register",11)})
    # A conditional path skips assignment; no definite write at the join.
    after,defs,reads,writes=micro([("CBRANCH",None,[V(2),B]),("COPY",A,[V(7)]),("COPY",B,[A])],s,set(),S,code,TRACK)
    check(("register",11) in reads and ("register",11) not in defs);check(("register",11) in writes)
    # Known condition prunes the skipped path in the micro CFG.
    p.write(s,B,p.val(1,0))
    after,defs,reads,writes=micro([("CBRANCH",None,[V(2),B]),("COPY",A,[V(7)]),("COPY",B,[A])],s,set(),S,code,TRACK)
    check(("register",11) not in reads and ("register",11) in defs);check(p.read(after,B,code)==p.val(1,7))
    # Unknown indirect IRAM access conservatively includes all tracked cells.
    after,defs,reads,writes=micro([("LOAD",A,[V(1),U]),("STORE",None,[V(1),U,V(5)])],{},set(),S,code,TRACK)
    check({("INTMEM",3),("INTMEM",4)}<=reads);check({("INTMEM",3),("INTMEM",4)}<=writes)
    check(not ({("INTMEM",3),("INTMEM",4)}&defs))
    # Direct/indirect alias writes are recognized.
    after,defs,reads,writes=micro([("STORE",None,[V(1),V(3),V(5)]),("LOAD",A,[V(1),V(3)])],{},set(),S,code,TRACK)
    check(("INTMEM",3) in defs and ("INTMEM",3) not in reads);check(p.read(after,A,code)==p.val(1,5))
    # Preservation proof: each free bit of A is retained except bit0.
    class Model:
        def __init__(self):self.code=code
        def transfer(self,entry,s,sp,ret):
            return p.execute([("INT_AND",A,[A,V(254)])],s,S,code)[0]
    m=Model();check(preserve(m,0,{},A,{},0)==254)
    # A fixed entry bit is never counted as a free preserved bit.
    s={};p.write(s,A,(128,128))
    check(preserve(m,0,s,A,{},0)==126)
    print("ABI_CONTRACT_REGRESSION_PASS checks="+str(checks))
if __name__=="__main__":main()
