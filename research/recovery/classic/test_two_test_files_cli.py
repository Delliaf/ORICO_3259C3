"""CLI integration checks, exclusively temporary ordinary files."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

def run():
    cli = Path(__file__).with_name("verify_two_test_files.py")
    checks = []
    def check(name, cond):
        if not cond:
            raise AssertionError(name)
        checks.append(name)
    with tempfile.TemporaryDirectory() as d:
        a, b, baseline = [Path(d)/n for n in ("A.bin","B.bin","baseline.json")]
        a.write_bytes(b"sample-A")
        b.write_bytes(b"sample-B")
        def call(action, aa=a, bb=b):
            args=[sys.executable,str(cli),action,"--a",str(aa),"--b",str(bb)]
            if action=="verify":
                args+=["--baseline",str(baseline)]
            r=subprocess.run(args,capture_output=True,text=True,check=False)
            return r.returncode,json.loads(r.stdout)
        rc, data=call("capture")
        check("capture_exit0", rc==0)
        check("capture_digests", data["files"]["A"]["sha256"]==hashlib.sha256(b"sample-A").hexdigest()
              and data["files"]["B"]["sha256"]==hashlib.sha256(b"sample-B").hexdigest())
        baseline.write_text(json.dumps(data),encoding="utf-8-sig")
        a.chmod(0o444); b.chmod(0o444)
        def stamp(p):
            s=p.stat()
            return s.st_size,s.st_mtime_ns
        before=stamp(a),stamp(b)
        rc,r=call("verify")
        check("readonly_match_exit0",rc==0 and r["state"]=="match")
        check("test_file_content_and_mtime_unchanged", before==(stamp(a),stamp(b))
              and a.read_bytes()==b"sample-A" and b.read_bytes()==b"sample-B")
        rc,r=call("verify",b,a)
        check("swapped_exit1",rc==1 and r["state"]=="mismatch")
        a.chmod(0o644); a.write_bytes(b"sample-X")
        rc,r=call("verify")
        check("corruption_exit1",rc==1 and r["files"]["A"]["state"]=="mismatch" and r["files"]["B"]["state"]=="match")
        a.unlink()
        rc,r=call("verify")
        check("missing_exit2",rc==2 and r["state"]=="inconclusive" and r["files"]["B"]["state"]=="match")
        baseline.write_text("{}")
        rc,r=call("verify")
        check("malformed_manifest_exit2",rc==2 and r["state"]=="inconclusive")
    return {"passed":len(checks),"checks":checks,"temporary_fixtures_only":True}

if __name__=="__main__":
    print(json.dumps(run(),sort_keys=True))
