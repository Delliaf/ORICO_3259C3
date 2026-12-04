#!/usr/bin/env python3
"""Original W2 decoded CFG DPTR constant provenance, strictly limited.

Walks branch/fall edges over classified instruction starts from all 0x90
MOV DPTR,#imm anchors. Tracks one logical selected DPTR only across instructions
whose original Ghidra P-code does NOT write DPTR halves or DPSEL. Stops at
CALL, RET, computed, other DPTR/DPS writes and out-of-image. Follows both
conditional branches as potentially feasible (not path-satisfiability proof).
This is a MAY-source candidate detector, not whole-firmware alias proof.
"""
import argparse,json,os,collections,hashlib
from pathlib import Path
from conditional_review import read_plan
from classified_decompiler import need,sha
ROOT=Path(__file__).resolve().parent
ORIGINAL_CODE_SHA="2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"
ORIGINAL_PCODE_SHA="26c6b679c8a9324b2a7d45d05354db1888867d5096b32e6ea7c5b57c5510d05b"
DPTR_WRITES=("register:82:","register:83:","register:84:","register:85:","register:86:")
MAX_STEPS=96
MAX_FORKS=12

def load_edges(p,starts):
    e=collections.defaultdict(list);counts=collections.Counter()
    for line in p.open():
        f=line.rstrip().split('\t')
        need(len(f)==3,"edge format")
        src,dst,kind=int(f[0]),int(f[1]),f[2]
        counts[kind]+=1
        if kind in ("fall","branch") and src in starts and dst in starts:
            e[src].append((dst,kind))
    return dict(e),counts

def load_writes(p,starts):
    d=collections.defaultdict(set)
    for line in p.open():
        if line.startswith("P\t"):
            f=line.rstrip().split('\t')
            src=int(f[1])
            if src in starts and f[4].startswith(DPTR_WRITES):
                d[src].add(f[4])
    return dict(d)

def expand(code,starts,edges,writes,max_steps=MAX_STEPS,max_forks=MAX_FORKS):
    roots=sorted(pc for pc,(n,_) in starts.items() if n==3 and code[pc]==0x90)
    hits={}
    cut=collections.Counter()
    visited=0
    roots_with_results=collections.Counter()
    covered=set()
    # Each root is a selected-DPTR constant source; each branch is potential,
    # no register bank/interrupt identity assumed. On any non-immediate P-code
    # DPTR/DPS writer, the constant becomes UNKNOWN so do not claim a target.
    for root in roots:
        value=(code[root+1]<<8)|code[root+2]
        todo=collections.deque([(root+3,value,1,0,(root,))])
        seen=set()
        while todo:
            pc,dptr,steps,forks,path=todo.popleft()
            if steps>max_steps:
                cut["limit_steps"]+=1;continue
            if pc not in starts:
                cut["out_of_classified"]+=1;continue
            key=(pc,dptr,forks)
            if key in seen:continue
            seen.add(key);visited+=1
            op=code[pc]
            if op==0x90:
                cut["overwritten_by_new_literal_DPTR"]+=1;continue
            if op==0xa3:
                dptr=(dptr+1)&0xffff
            elif pc in writes:
                cut["unknown_DPTR_or_DPSEL_writer"]+=1;continue
            if op in (0xf0,0xe0):
                kind="write" if op==0xf0 else "read"
                tup=(root,pc,dptr,kind)
                old=hits.get(tup)
                if old is None or len(path)<len(old):
                    hits[tup]=path+(pc,)
                covered.add(pc)
                roots_with_results[root]+=1
            successors=edges.get(pc,())
            if not successors:
                cut["control_barrier_or_return"]+=1;continue
            if len(successors)>1 and forks>=max_forks:
                cut["limit_branch_forks"]+=1;continue
            for dst,etype in successors:
                todo.append((dst,dptr,steps+1,forks+(len(successors)>1),path+(pc,)))
    return roots,hits,cut,visited,covered

def main():
 ap=argparse.ArgumentParser(description=__doc__)
 ap.add_argument("scratch",type=Path)
 ap.add_argument("--out",type=Path,required=True)
 a=ap.parse_args()
 need(os.environ.get("GITHUB_ACTIONS","").lower()!="true","original private data forbidden in CI")
 os.umask(0o077)
 a.out.mkdir(mode=0o700,parents=False,exist_ok=False)
 base=a.scratch/"owner-decompile.S2gDec/original-plan/w2"
 pins=json.loads((ROOT/"original-decompile-results.json").read_text())["views"]["w2"]
 code,starts,_=read_plan(base,"w2",pins)
 need(len(code)==0xdf65 and sha(code)==ORIGINAL_CODE_SHA,"original pinned W2 logical CODE")
 need(len(starts)==29363 and pins["pcode_ops"]==343054,"original P-code classified instruction count")
 need(sha((base/"export/pcode.tsv").read_bytes())==ORIGINAL_PCODE_SHA,"actual original P-code export SHA")
 edges,counts=load_edges(base/"raw-edges.tsv",starts)
 need(counts=={"fall":25332,"branch":3465,"call":1760,"barrier":1760},"original full CFG edge census changed")
 writes=load_writes(base/"export/pcode.tsv",starts)
 need(len(writes)>5000,"DPTR/DPS original Ghidra-pcode source write sites")
 roots,hits,cut,visited,covered=expand(code,starts,edges,writes)
 to_000f=[(root,site,direction,path) for (root,site,target,direction),path in hits.items() if target==0xf]
 targets=collections.Counter((target,direction) for (root,site,target,direction) in hits)
 target_writes=collections.defaultdict(set)
 for root,pc,target,direction in hits:
    if direction=="write":target_writes[target].add(pc)
 details={
  "private_000f_candidate_source_paths":[{"root":f"{root:04X}","site":f"{pc:04X}","operation":direction,"path":[f"{x:04X}" for x in path]} for root,pc,direction,path in sorted(to_000f)],
  "private_0_to_ff_target_write_starts":{
    f"{target:04X}":[f"{pc:04X}" for pc in sorted(sites)]
    for target,sites in target_writes.items() if target<=0xff
  },
  "sample_unique_target_counts":[[f"{target:04X}",kind,n] for (target,kind),n in targets.most_common(100)],
  "cut_counts":dict(sorted(cut.items())),
  "provenance_is_CFG_may_not_actual_path_feasibility":True
 }
 (a.out/"private-cfg-provenance.json").write_text(json.dumps(details,indent=2,sort_keys=True)+"\n")
 write000f=sorted(set(site for root,site,direction,path in to_000f if direction=="write"))
 read000f=sorted(set(site for root,site,direction,path in to_000f if direction=="read"))
 result={
  "scope":"original W2 57189-byte CODE original Ghidra CFG MAY provenance for selected 8051 logical DPTR immediate constants under branch/fall and actual P-code register writes",
  "original_code_sha256":sha(code),
  "original_pcode_sha256":ORIGINAL_PCODE_SHA,
  "original_cfg_sha256":sha((base/"raw-edges.tsv").read_bytes()),
  "original_ghidra_classified_instruction_starts":len(starts),
  "original_literal_mov_dptr_immediate_roots":len(roots),
  "original_pcode_dptr_dps_writer_instruction_starts":len(writes),
  "actual_original_cfg_edges":sum(counts.values()),
  "actual_cfg_calls_cut":counts["call"],
  "actual_cfg_barriers_cut":counts["barrier"],
  "per_root_candidate_states_visited":visited,
  "unique_root_site_target_operation_provenance_hits":len(hits),
  "unique_original_movx_sites_reached":len(covered),
  "unique_possible_target_addresses":len(set(target for root,pc,target,kind in hits)),
  "possible_original_xdata_000f_write_sites":[f"{x:04X}" for x in write000f],
  "possible_original_xdata_000f_read_sites":[f"{x:04X}" for x in read000f],
  "possible_original_xdata_000f_provenance_records":len(to_000f),
  "range_0000_00ff_distinct_candidate_write_sites":len(set().union(*(s for k,s in target_writes.items() if k<=0xff))),
  "max_steps":MAX_STEPS,
  "max_branch_forks":MAX_FORKS,
  "cuts":dict(sorted(cut.items())),
  "private_complete_candidates_sha256":sha((a.out/"private-cfg-provenance.json").read_bytes()),
  "limitations":[
    "Branch targets and fallthrough from original Ghidra CFG are possible paths, not proven path-condition satisfiable.",
    "Stops before any original CALL/return/computed JMP or non-literal Ghidra P-code DPTR/DPSEL write; does not prove absence of all indirect aliases.",
    "No path from original CPU reset/ROM/IRQ and no actual XDATA000F MMIO semantics, only decoded original Ghidra W2 logical CODE window0000..DF64.",
    "Source provenance candidate address is not proof of actual write executed; independent native/Ghidra replay needed for any newly selected real candidate."
  ]
 }
 (a.out/"summary.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
 print("W2_CFG_DPTR_EXPANSION_PASS roots",len(roots),"states",visited,"hits",len(hits),
       "write000f",[f"{x:04X}" for x in write000f],"read000f",[f"{x:04X}" for x in read000f],
       "distinct XDATA targets",result["unique_possible_target_addresses"])
if __name__=="__main__":main()
