#!/usr/bin/env python3
"""Merge local evidence separately from conservative TOP; never approve patches."""
import argparse
import hashlib
import json
from pathlib import Path
import code_data_audit as base

W05 = {
 "classic-exp02.json":"3485e6e8cd6dd452ecef3f8fc7f9d449d0dff896",
 "classic-exp02-power-page-r1.json":"df0fcfcc26f2d0548179480d0917d3a9d80b928f",
 "classic-exp02-power-policy-r2.json":"84bdb8a0974e9d8a0250f850d5f64192ede07306",
 "classic-exp02-r1-error-fallback.json":"dfaa4f90ed57fd997df28b8d6cf7364650cf668f",
 "classic-exp02-r1-error-latch.json":"48c8aece28d0d0adc36215d9d68e8240009ce70c",
}
RAW = "6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
CALLS = {0xd6f4:(0xd6ef,(0x269a,0x594d,0xb8c6,0xcc6b,0xcd5a,0xd0e0,0xd108,0xd49c,0xd7fe)),
         0xd8b8:(0xd8b3,(0x2440,0x25a1,0x261e,0x2666,0x343d,0x34af,0x3511,0x8658,0x9251))}
# Known original-prefix fixtures only; not all-path root set.


def read_set(rows):
    result=0
    for site,a,b in rows:
        pc,lo,hi=map(lambda x:int(x,16),(site,a,b))
        base.need(0<=pc<base.LIMIT and hi<=base.LIMIT,"witness span")
        result|=base.interval(lo,hi)
    return result


def compare(reserved,changed,finite,synthetic):
    base.need(changed&~reserved==0,"changed outside reservation")
    return {"reserved":reserved.bit_count(),"declared_changed":changed.bit_count(),
            "known_context_reserved_overlap":(reserved&finite).bit_count(),
            "known_context_changed_overlap":(changed&finite).bit_count(),
            "synthetic_reserved_overlap":(reserved&synthetic).bit_count(),
            "synthetic_changed_overlap":(changed&synthetic).bit_count(),
            "synthetic_changed_addresses":base.ranges(changed&synthetic),
            "all_path_unknown":True,"release_approved":False}


def checked_manifest(data,code,finite,synthetic):
    manifest=json.loads(data)
    base.need(manifest["schema"]==2 and manifest["baseline_sha256"]==RAW,"manifest baseline")
    reserved=changed=0
    for e in manifest["edits"]:
        a=int(e["offset"],16);old=bytes.fromhex(e["expected"]);new=bytes.fromhex(e["replacement"])
        base.need(e["window"]=="W2" and e["bank"]=="both" and len(old)==len(new)>0 and 0<=a and a+len(old)<=len(code) and code[a:a+len(old)]==old,"manifest precondition")
        span=base.interval(a,a+len(old));base.need(not reserved&span,"overlap")
        reserved|=span;changed|=base.address_set(a+i for i,(b,c) in enumerate(zip(old,new)) if b!=c)
    return compare(reserved,changed,finite,synthetic)


def audit(code_path,evidence,report_path,w05,candidates=()):
    code=code_path.read_bytes()
    base.need(hashlib.sha256(code).hexdigest()==base.CODE_SHA,"baseline identity")
    tables=base.read_evidence(evidence);domains=base.catalog_domains(tables)
    finite=0
    for _,bits,_ in domains.values():
        if bits!=base.FULL:finite|=bits
    base.need(finite.bit_count()==1515,"old catalog")
    for pc,(entry,calls) in CALLS.items():
        local=0
        for p in calls:
            base.need(code[p] in (2,18) and int.from_bytes(code[p+1:p+3],"big")==entry and code[p-4]==0x7e and code[p-2]==0x7f,"logger prefix")
            start=code[p-3]*256+code[p-1]
            end=code.index(0,start)+1
            local|=base.interval(start,end)
        base.need(local.bit_count()==(129 if pc==0xd6f4 else 97),"logger domain")
        finite|=local
    base.need(finite.bit_count()==1741,"prior combined union")
    data=report_path.read_bytes();base.need(base.sha(data)=="35e167bd7a5bbd9efb1fe33fc7be4db02f227dad0e1020f61012b17b0dfa4e2e","native report identity")
    r=json.loads(data)
    base.need(r["global_code_data_equivalence_proven"] is False,"report scope")
    base.need(r["counts"]=={"code_reads":20896,"copy":672,"descriptor_producers":20,"descriptor_reads":5024,"generic":96,"kind1_xdata":256,"steps":247160,"unknown":400,"xdata_reads":940,"xdata_writes":15512},"witness count")
    base.need(r["trace_sha256"]=="85545704ab72573f6d7413eb77f76b6d79619e65a55de8fa2d3c109fc4f86a58","native trace identity")
    base.need([len(r[k]) for k in ("copy_intervals","generic_intervals","descriptor_intervals","synthetic_witnesses")]==[21,6,20,25],"witness inventory")
    local=0
    for k in ("copy_intervals","generic_intervals","descriptor_intervals"):
        local|=read_set(r[k])
    synthetic=base.address_set(int(a,16) for _,a in r["synthetic_witnesses"])
    base.need(synthetic.bit_count()==5,"synthetic inventory")
    combined=finite|local
    comparisons={}
    for name,pin in W05.items():
        data=(w05/name).read_bytes();base.need(base.blob(data)==pin,"manifest identity "+name)
        comparisons[name]=checked_manifest(data,code,combined,synthetic)
    extra=[]
    for path in candidates:
        data=path.read_bytes()
        extra.append({"sha256":base.sha(data),"comparison":checked_manifest(data,code,combined,synthetic)})
    profiles={}
    for name,spans in base.PROFILES.items():
        reserved=0
        for span in spans:reserved|=base.interval(*base.SPANS[span])
        profiles[name]={"reserved":reserved.bit_count(),"known_context_overlap":(reserved&combined).bit_count(),
                        "synthetic_overlap":(reserved&synthetic).bit_count(),"actual_changed_bytes_checked":False,
                        "all_path_unknown":True,"release_approved":False}
    return {"prior_conditional_union":finite.bit_count(),"new_known_local_union":local.bit_count(),
            "combined_known_context_union":combined.bit_count(),"new_addresses":(local&~finite).bit_count(),
            "synthetic_addresses":synthetic.bit_count(),"known_local_ranges":base.ranges(local),
            "synthetic_witnesses":r["synthetic_witnesses"],"W05":comparisons,"additional_W2_both_bank_manifests":extra,"W08_historical_spans":profiles,
            "dynamic_sites_with_specific_unresolved_sources":["5A0E","AB2E","D6F4","D8B8"],
            "all_43_W2_path_domains_remain_TOP":True,"release_approved":False,
            "scope":"conditional static catalog and concrete local native witnesses; no all-path exclusion, no packed image comparison"}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("code","evidence","report","w05"):p.add_argument(n,type=Path)
    p.add_argument("--candidate",type=Path,action="append",default=[])
    a=p.parse_args();print(json.dumps(audit(a.code,a.evidence,a.report,a.w05,a.candidate),sort_keys=True))
