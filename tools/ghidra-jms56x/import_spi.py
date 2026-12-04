#!/usr/bin/env python3
"""Read-only, hash/CRC-gated SPI import into isolated Ghidra projects."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import types

PIN = "efef63b5e3ddb0b6d5336c26baa075a906a6c629"
BASELINE = "6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
PARSER = {
    "codec": "4ad6af6715dc9eee19d80a7376d5b9e6712893221c44e541337407422530ae1d",
    "spi": "d47f3c724c899c99ab3a8faed8ac11be14a6548c6b93ad2f79b13e286f2b437c",
}

def parser(root):
    name = "_orico_pinned_e0"
    package = types.ModuleType(name)
    package.__path__ = []
    sys.modules[name] = package
    for module, digest in PARSER.items():
        p = root/"emulator"/"memory"/(module+".py")
        data = p.read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"unverified E0 parser source: {p.name}; use pin {PIN}")
        fqname = name+"."+module
        spec = importlib.util.spec_from_loader(fqname, loader=None, origin=str(p))
        m = importlib.util.module_from_spec(spec)
        m.__file__ = str(p)
        sys.modules[fqname] = m
        exec(compile(data, str(p), "exec"), m.__dict__)
    return sys.modules[name+".spi"]

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("spi", type=Path)
    a.add_argument("--emulator-root",type=Path,required=True,help="checkout containing the pinned E0 parser")
    a.add_argument("--ghidra",type=Path,required=True)
    a.add_argument("--out",type=Path,required=True,help="new private directory; must not exist")
    a.add_argument("--bank",type=int,choices=[0,1],required=True)
    a.add_argument("--window",type=int,choices=[1,2],required=True)
    a.add_argument("--profile",choices=["standard","jms56x-w2"],default="standard")
    a.add_argument("--expected-sha256",default=BASELINE)
    a.add_argument("--prepare-only",action="store_true")
    a.add_argument("--analyze",action="store_true",help="opt in to speculative auto-analysis")
    opt=a.parse_args()
    if opt.profile=="jms56x-w2" and opt.window!=2:
        a.error("candidate Dual DPTR profile is restricted to W2")
    if opt.prepare_only and opt.analyze:
        a.error("--prepare-only cannot be combined with --analyze")
    os.umask(0o077)
    spi=parser(opt.emulator_root.resolve())
    data=spi.read_source(opt.spi)
    image=spi.parse(data,opt.expected_sha256)
    code=image.code(opt.bank,opt.window)
    sha=hashlib.sha256(code).hexdigest()
    lang="8051:BE:16:JMS56x-W2-experimental" if opt.profile=="jms56x-w2" else "8051:BE:16:default"
    out=opt.out.resolve()
    out.mkdir(mode=0o700,parents=False,exist_ok=False)
    payload=out/"window.bin"
    payload.write_bytes(code)
    manifest={
        "spi_sha256": image.digest, "baseline": image.digest==BASELINE,
        "parser_pin": PIN, "bank":opt.bank, "window":opt.window,
        "window_sha256":sha, "size":len(code), "language":lang,
        "code_base":"0x0000", "physical_mapping_verified":False,
        "mapping":"flat separate window, hypothesis only; no ROM/bank switching",
        "autoanalysis_requested":opt.analyze, "state":"prepared",
        "intake":image.report(),
    }
    mp=out/"manifest.json"
    def save(): mp.write_text(json.dumps(manifest,indent=2)+"\n")
    save()
    if not opt.prepare_only:
        project=out/"project"
        project.mkdir()
        cmd=[str(opt.ghidra.resolve()/"support/analyzeHeadless"),str(project),
             f"bank{opt.bank}_w{opt.window}","-import",str(payload),
             "-loader","BinaryLoader","-processor",lang,"-cspec","default",
             "-max-cpu","1","-analysisTimeoutPerFile","120"]
        if not opt.analyze: cmd+=["-noanalysis"]
        env=dict(os.environ,GHIDRA_HEADLESS_MAXMEM="768M")
        try:
            with (out/"analysis.log").open("w") as log:
                subprocess.run(cmd,stdout=log,stderr=subprocess.STDOUT,env=env,timeout=240,check=True)
            result=(out/"analysis.log").read_text(errors="replace")
            if "REPORT: Import succeeded" not in result or (opt.analyze and "REPORT: Analysis succeeded" not in result):
                raise RuntimeError("headless import/analysis not confirmed; inspect local log")
            manifest["state"]="imported"
        except Exception:
            manifest["state"]="failed"
            save()
            raise
        save()
    print(json.dumps({"state":manifest["state"],"bank":opt.bank,"window":opt.window,"language":lang,"bytes":len(code),"window_sha256":sha,"physical_mapping_verified":False}))
if __name__=="__main__":
    main()
