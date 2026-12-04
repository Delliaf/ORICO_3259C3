#!/usr/bin/env python3
"""Build a sparse, explicit CODE/ROM context from verified local SPI.
Never infer hardware bank selection or classify padding as ROM.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from import_spi import parser, BASELINE, PIN
from page_hypothesis import valid_sfr

def sha(data):
    return hashlib.sha256(data).hexdigest()

def validate_interval(start, size):
    if type(start) is not int or type(size) is not int or not 0 <= start < 65536 or not 1 <= size <= 65536-start:
        raise ValueError("invalid 16-bit CODE interval")

def build_segments(code, start, limit, rom_spec, spec_dir):
    validate_interval(start, limit)
    if limit > len(code):
        raise ValueError("CODE length exceeds verified window")
    items=[({"start":start,"length":limit,"kind":"window","source":"verified SPI view","sha256":sha(code[:limit])},code[:limit])]
    if not isinstance(rom_spec,list):
        raise ValueError("ROM specification must be a list")
    for row in rom_spec:
        if not isinstance(row,dict):
            raise ValueError("ROM interval must be an object")
        if set(row)-{"start","length","source","file","sha256"}:
            raise ValueError("unknown ROM field")
        pos,n,source=row["start"],row["length"],row["source"]
        validate_interval(pos,n)
        if not isinstance(source,str) or not source.strip() or len(source)>500:
            raise ValueError("explicit ROM provenance required")
        data=None
        if "file" in row:
            path=(spec_dir/row["file"]).resolve()
            if not path.is_file() or path.stat().st_size!=n:
                raise ValueError("ROM file size mismatch")
            data=path.read_bytes()
            if len(data)!=n or sha(data)!=row.get("sha256"):
                raise ValueError("ROM hash mismatch")
        elif "sha256" in row:
            raise ValueError("unknown ROM must not have a hash")
        items.append(({"start":pos,"length":n,"kind":"rom-bytes" if data is not None else "rom-unresolved",
                       "source":source,"sha256":sha(data) if data is not None else None},data))
    ordered=sorted(items,key=lambda pair:pair[0]["start"])
    end=0
    for meta,_ in ordered:
        if meta["start"]<end: raise ValueError("overlapping CODE intervals")
        end=meta["start"]+meta["length"]
    return items

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("spi",type=Path)
    a.add_argument("--emulator-root",type=Path,required=True)
    a.add_argument("--ghidra",type=Path,required=True)
    a.add_argument("--out",type=Path,required=True)
    a.add_argument("--bank",type=int,choices=[0,1],required=True)
    a.add_argument("--window",type=int,choices=[1,2],required=True)
    a.add_argument("--code-base",type=lambda s:int(s,0),default=0)
    a.add_argument("--code-limit",type=lambda s:int(s,0))
    a.add_argument("--rom-spec",type=Path,help="local JSON list of explicitly declared intervals")
    a.add_argument("--profile",choices=["standard","jms56x-w2","jms56x-w1-sp","jms56x-w2-sp","jms56x-w1-alias","jms56x-w2-alias","jms56x-w1-alu","jms56x-w2-alu"],default="standard")
    a.add_argument("--page-sfr",type=lambda s:int(s,0),help="explicit previously installed page hypothesis")
    a.add_argument("--ack-page-hypothesis",action="store_true")
    a.add_argument("--expected-sha256",default=BASELINE)
    a.add_argument("--prepare-only",action="store_true")
    o=a.parse_args()
    if o.profile.startswith("jms56x-w2") and o.window!=2:
        a.error("candidate W2 language is restricted to Window 2")
    if o.profile.startswith("jms56x-w1") and o.window!=1:
        a.error("candidate W1 language is restricted to Window 1")
    if o.page_sfr is not None and (o.profile!="jms56x-w2" or o.window!=2 or not valid_sfr(o.page_sfr) or not o.ack_page_hypothesis):
        a.error("page hypothesis requires W2 profile, valid non-aliased SFR and explicit acknowledgment")
    if o.ack_page_hypothesis and o.page_sfr is None:
        a.error("acknowledgment requires --page-sfr")
    os.umask(0o077)
    spi=parser(o.emulator_root.resolve())
    image=spi.parse(spi.read_source(o.spi),o.expected_sha256)
    code=image.code(o.bank,o.window)
    limit=o.code_limit if o.code_limit is not None else (min(len(code),0xdf65) if o.window==2 else len(code))
    spec=json.loads(o.rom_spec.read_text()) if o.rom_spec else []
    items=build_segments(code,o.code_base,limit,spec,o.rom_spec.resolve().parent if o.rom_spec else Path.cwd())
    lang={"standard":"8051:BE:16:default","jms56x-w2":"8051:BE:16:JMS56x-W2-experimental",
          "jms56x-w1-sp":"8051:BE:16:JMS56x-W1-SP-experimental","jms56x-w2-sp":"8051:BE:16:JMS56x-W2-SP-experimental",
          "jms56x-w1-alias":"8051:BE:16:JMS56x-W1-alias-experimental","jms56x-w2-alias":"8051:BE:16:JMS56x-W2-alias-experimental",
          "jms56x-w1-alu":"8051:BE:16:JMS56x-W1-alu-experimental","jms56x-w2-alu":"8051:BE:16:JMS56x-W2-alu-experimental"}[o.profile]
    if o.page_sfr is not None:
        lang=f"8051:BE:16:JMS56x-W2-page{o.page_sfr:02X}-hypothesis"
    manifest={"schema":1,"spi_sha256":image.digest,"parser_pin":PIN,"bank":o.bank,"window":o.window,
              "profile":lang,"page_sfr_hypothesis":o.page_sfr,"physical_mapping_verified":False,"state":"prepared",
              "segments":[m for m,_ in items]}
    identity={k:v for k,v in manifest.items() if k!="state"}
    manifest["context_sha256"]=sha(json.dumps(identity,sort_keys=True,separators=(",",":")).encode())
    out=o.out.resolve()
    out.mkdir(mode=0o700,parents=False,exist_ok=False)
    lines=[]
    for i,(meta,data) in enumerate(items):
        name=f"segment-{i}.bin"
        if data is not None: (out/name).write_bytes(data)
        lines.append("\t".join((str(meta["start"]),str(meta["length"]),meta["kind"],name if data is not None else "-",meta["sha256"] or "-")))
    (out/"map.tsv").write_text("\n".join(lines)+"\n")
    def save(): (out/"context.json").write_text(json.dumps(manifest,indent=2)+"\n")
    save()
    if not o.prepare_only:
        (out/"project").mkdir()
        cmd=[str(o.ghidra.resolve()/"support/analyzeHeadless"),str(out/"project"),
             "context-"+manifest["context_sha256"][:12],"-import",str(out/"segment-0.bin"),
             "-loader","BinaryLoader","-loader-baseAddr",hex(o.code_base),"-processor",lang,
             "-cspec","default","-noanalysis","-max-cpu","1","-scriptPath",str(Path(__file__).resolve().parent),
             "-postScript","SparseCode.java",str(out/"map.tsv")]
        try:
            with (out/"analysis.log").open("w") as log:
                subprocess.run(cmd,stdout=log,stderr=subprocess.STDOUT,check=True,timeout=240,
                               env=dict(os.environ,GHIDRA_HEADLESS_MAXMEM="768M"))
            log=(out/"analysis.log").read_text(errors="replace")
            if "SPARSE_CODE_PASS" not in log or "REPORT: Import succeeded" not in log:
                raise RuntimeError("sparse import failed; inspect local analysis.log")
            manifest["state"]="imported"
        except Exception:
            manifest["state"]="failed";save();raise
        save()
    print(json.dumps({"state":manifest["state"],"context_sha256":manifest["context_sha256"],
                      "segments":len(items),"physical_mapping_verified":False}))
if __name__=="__main__":
    main()
