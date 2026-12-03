"""Synthetic subprocess tests; all writes confined to a fresh temporary directory."""
import tempfile, shutil
from pathlib import Path
import sys
with tempfile.TemporaryDirectory(prefix="classic-observation-cli-") as tmp:
    target=Path(tmp)/"review.py"
    shutil.copyfile(Path(__file__).with_name("review_standalone_observations.py"),target)
    sys.argv=[__file__,str(target)]
    import importlib.util, json, pathlib, subprocess, sys
    p=pathlib.Path(sys.argv[1])
    spec=importlib.util.spec_from_file_location("review",p)
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    file=p.parent/"input.json"
    def check(name,data,code,status):
        file.write_bytes(data)
        before=file.read_bytes(),file.stat().st_mtime_ns
        proc=subprocess.run([sys.executable,str(p),str(file)],capture_output=True,text=True)
        assert proc.returncode==code,(name,proc.returncode,proc.stdout,proc.stderr)
        out=json.loads(proc.stdout)
        assert out["status"]==status,(name,out)
        assert (file.read_bytes(),file.stat().st_mtime_ns)==before
        assert not any(out[k] for k in ("physical_qualification","admission","release","durability_proven"))
        return name
    def encoded(r): return json.dumps(r).encode()
    checks=[]
    base=m.fixture()
    checks.append(check("valid_bom",b"\xef\xbb\xbf"+encoded(base),0,"consistent_declared_pair_only"))
    base["candidate"]["data_mismatch"]=True
    checks.append(check("anomaly",encoded(base),1,"stop_review"))
    base=m.fixture();base["stock"]["first_spindle_stop"]={"state":"none_observed"}
    checks.append(check("no_stock_transition",encoded(base),2,"insufficient"))
    checks.append(check("duplicate_keys",b'{"stock":null,"stock":{}}',2,"invalid"))
    checks.append(check("malformed",b'{',2,"invalid"))
    checks.append(check("not_object",b'[]',2,"invalid"))
    file.unlink()
    p2=subprocess.run([sys.executable,str(p),str(file)],capture_output=True,text=True)
    assert p2.returncode==2 and json.loads(p2.stdout)["status"]=="invalid"
    checks.append("missing_file")
    print(json.dumps({"cli_checks":len(checks),"checks":checks,"outcome":"pass"},sort_keys=True))
