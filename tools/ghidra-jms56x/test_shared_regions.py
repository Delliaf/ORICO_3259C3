#!/usr/bin/env python3
"""Synthetic graph tests of entry-specific region boundaries."""
from collections import defaultdict
from shared_regions import region,build

def graph(code,edges,issues=()):
    ops={i:[] for i in edges}
    for _,es in edges.items():
        for t,k in es:ops.setdefault(t,[])
    return {},{},{0},ops,defaultdict(list,edges),list(issues)
def fixture():
    b=bytearray(128)
    b[0]=b[3]=0x12;b[6]=0x22
    b[16]=0x02;b[32]=0x22
    e={0:[(16,"call"),(3,"barrier")],3:[(32,"call"),(6,"barrier")],6:[],16:[(32,"branch")],32:[]}
    return b,e
def main():
    b,e=fixture();g=graph(b,e)
    ordinary,regions,refused,owners=build(b,g)
    assert set(ordinary)=={32} and set(regions)=={16}
    assert regions[16]==({16,32},{32}) and owners[32]=={16,32}
    assert not refused
    # A shared suffix with no direct call target also retains both entries.
    b[48]=0x22;e[16]=[(48,"branch")];e[32]=[(48,"branch")];e[48]=[]
    ordinary,regions,refused,owners=build(b,graph(b,e))
    assert not ordinary and set(regions)=={16,32} and owners[48]=={16,32}
    # A normal call is not a local jump; the continuation is in the body.
    b[16]=0x12;b[19]=0x22;e[16]=[(32,"call"),(19,"barrier")];e[19]=[]
    assert region(b,graph(b,e),16)==({16,19},{19})
    # Special return past inline data must remain refused.
    e[16]=[(32,"call"),(19,"barrier"),(48,"barrier")]
    def rejects(entry,reason,issues=()):
        try:region(b,graph(b,e,issues),entry)
        except ValueError as ex:assert str(ex)==reason,(str(ex),reason)
        else:raise AssertionError(reason)
    rejects(16,"special-or-unresolved-call")
    e[16]=[(32,"branch")];rejects(16,"unresolved",[(32,"computed")])
    e[32]=[(32,"branch")];rejects(16,"no-ret")
    e[16]=[(32,"branch"),(48,"fall")];rejects(16,"no-ret-path")
    e[32]=[(32,"branch"),(48,"fall")]
    assert region(b,graph(b,e),16)==({16,32,48},{48})
    b[48]=0x32;rejects(16,"nonordinary-exit")
    print("SHARED_REGION_REGRESSION_PASS cases=8")
if __name__=="__main__":main()
