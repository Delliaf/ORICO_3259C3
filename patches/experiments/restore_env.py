#!/usr/bin/env python3
"""Restore pinned W08 source dependencies and SDCC on Linux amd64.

The owner supplies the original image separately. Never fetch or publish it.
Cache mode is entirely offline. --github-cli uses the owner's existing
read-authorized gh login, not credentials embedded in this repository.
"""
import argparse
import concurrent.futures
import hashlib
import json
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import urllib.request

HERE=Path(__file__).resolve().parent
LOCK=HERE/"dependency-lock.json"

def require(ok,message):
    if not ok:raise ValueError(message)

def sha(data,kind):
    if kind=="blob":return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
    return hashlib.sha256(data).hexdigest()

def validate_lock(lock):
    require(lock["schema"]==1 and lock["repository"]=="Delliaf/ORICO_3259C3" and
            lock["architecture"]=="linux-amd64","dependency lock identity")
    require(len(lock["sources"])==142 and len(lock["packages"])==3,"dependency lock count")
    paths=set()
    for x in lock["sources"]+lock["packages"]:
        p=Path(x["path"])
        require(not p.is_absolute() and ".." not in p.parts and str(p)==x["path"] and
                p not in paths,"invalid or duplicate dependency path")
        paths.add(p)
        if "sha" in x:
            m=re.fullmatch(r"https://raw\.githubusercontent\.com/Delliaf/ORICO_3259C3/([0-9a-f]{40})/(.+)",x["url"])
            require(m is not None and re.fullmatch(r"[0-9a-f]{40}",x["sha"]) is not None and
                    p.parts[0]=="deps" and "/".join(p.parts[2:])==m[2],"invalid source pin")
        else:
            require(p.parent==Path("toolchain/debs") and
                    x["url"]=="https://deb.debian.org/debian/pool/main/s/sdcc/"+p.name and
                    re.fullmatch(r"[0-9a-f]{64}",x["sha256"]) is not None,"invalid package pin")
    return lock

def obtain(x,cache,github_cli):
    if cache is not None:return (cache/x["path"]).read_bytes()
    if github_cli and "sha" in x:
        # Git blob API response is base64. Read exact pinned object.
        import base64
        r=subprocess.run(["gh","api","--hostname","github.com",
                          "repos/Delliaf/ORICO_3259C3/git/blobs/"+x["sha"]],
                         check=True,capture_output=True,timeout=60)
        result=json.loads(r.stdout)
        require(result["encoding"]=="base64" and result["sha"]==x["sha"],"Git blob response")
        return base64.b64decode("".join(result["content"].split()),validate=True)
    with urllib.request.urlopen(x["url"],timeout=45) as f:return f.read()

def restore(dest,cache=None,github_cli=False):
    require(platform.system()=="Linux" and platform.machine() in ("x86_64","amd64"),"Linux amd64 required")
    require(sys.version_info>=(3,10),"Python 3.10+ required")
    for tool in ("gcc","dpkg-deb"):
        require(shutil.which(tool),tool+" required")
    lock=validate_lock(json.loads(LOCK.read_text()))
    dest=dest.resolve()
    require(not dest.is_relative_to(HERE.parent.parent) and dest.parent.is_dir() and not dest.exists(),
            "destination must be new, outside repository")
    dest.mkdir(mode=0o700,exist_ok=False)
    try:
        def fetch(x):
            data=obtain(x,cache,github_cli)
            kind="blob" if "sha" in x else "sha256"
            expected=x["sha"] if kind=="blob" else x["sha256"]
            require(sha(data,kind)==expected,"dependency hash mismatch: "+x["path"])
            p=dest/x["path"];p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(fetch,lock["sources"]+lock["packages"]))
        root=dest/"toolchain/root";root.mkdir()
        for x in lock["packages"]:
            subprocess.run(["dpkg-deb","-x",str(dest/x["path"]),str(root)],check=True,timeout=60)
        import os
        toolchain=root/"usr"
        env={**os.environ,"PATH":str(toolchain/"bin")+os.pathsep+os.environ.get("PATH",""),
             "SDCC_HOME":str(toolchain)}
        sdcc=subprocess.run(["sdcc","--version"],env=env,check=True,capture_output=True,text=True,timeout=15).stdout.splitlines()[0]
        ucsim=subprocess.run(["ucsim_51","-v"],env=env,check=True,capture_output=True,text=True,timeout=15).stdout.strip()
        require("4.5.0 #15242" in sdcc and "0.8.15" in ucsim,"toolchain version mismatch")
        result={"lock_sha256":sha(LOCK.read_bytes(),"sha256"),"verified_sources":len(lock["sources"]),
                "verified_packages":len(lock["packages"]),"sdcc":sdcc,"ucsim":ucsim,
                "python":platform.python_version(),"gcc":subprocess.run(["gcc","--version"],check=True,capture_output=True,text=True,timeout=15).stdout.splitlines()[0],
                "original_downloaded":False,"hardware_validated":False}
        (dest/"environment.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        return result
    except BaseException:
        shutil.rmtree(dest)
        raise

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("destination",type=Path);group=p.add_mutually_exclusive_group()
    group.add_argument("--cache",type=Path);group.add_argument("--github-cli",action="store_true")
    a=p.parse_args(argv)
    try:print(json.dumps(restore(a.destination,a.cache,a.github_cli),sort_keys=True,indent=2))
    except (OSError,ValueError,TypeError,RuntimeError,subprocess.SubprocessError) as e:
        print("FAIL: "+str(e),file=sys.stderr);return 1
    return 0
if __name__=="__main__":sys.exit(main())
