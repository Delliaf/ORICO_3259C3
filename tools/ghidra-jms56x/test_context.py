#!/usr/bin/env python3
"""Regression for explicit CODE/ROM contexts using only hash-pinned synthetic SPI."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from code_context import build_segments

def sha(b): return hashlib.sha256(b).hexdigest()

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("ghidra",type=Path)
    a.add_argument("emulator_root",type=Path)
    o=a.parse_args()
    root=o.emulator_root.resolve()
    for rel,digest in {
      "emulator/memory/codec.py":"4ad6af6715dc9eee19d80a7376d5b9e6712893221c44e541337407422530ae1d",
      "emulator/memory/spi.py":"d47f3c724c899c99ab3a8faed8ac11be14a6548c6b93ad2f79b13e286f2b437c",
      "emulator/tests/test_spi.py":"265fdbb9972dcf42c0574f95efd11f8131d559d3f9d04f2c45c8c93a75a8bd12",
    }.items():
        if sha((root/rel).read_bytes())!=digest: raise ValueError(f"unverified {rel}")
    for p in (root/"emulator",root/"emulator/memory",root/"emulator/tests"):
        if (p/"__init__.py").exists(): raise ValueError("unexpected package initializer")
    sys.path.insert(0,str(root))
    from emulator.tests.test_spi import synthetic
    raw=synthetic()
    digest=sha(raw)
    assert digest=="9f4ead752cc30d81b05de4725f46358d5c6bd8cc476f45eb41ab477cfc2985fd"
    with tempfile.TemporaryDirectory() as td:
        d=Path(td)
        spi=d/"synthetic.bin";spi.write_bytes(raw)
        rom=bytes.fromhex("742a22");(d/"rom.bin").write_bytes(rom)
        spec=d/"rom.json"
        spec.write_text(json.dumps([
            {"start":0xe000,"length":16,"source":"synthetic unresolved"},
            {"start":0xf000,"length":3,"source":"synthetic provided","file":"rom.bin","sha256":sha(rom)}
        ]))
        script=Path(__file__).with_name("code_context.py").resolve()
        cases=0
        def invoke(name,bank=0,win=2,profile="jms56x-w2",extra=(),fail=None):
            nonlocal cases
            out=d/name
            cmd=[sys.executable,str(script),str(spi),"--emulator-root",str(root),"--ghidra",str(o.ghidra.resolve()),
                "--out",str(out),"--bank",str(bank),"--window",str(win),"--profile",profile,
                "--expected-sha256",digest,*extra]
            p=subprocess.run(cmd,capture_output=True,text=True,timeout=260)
            if fail:
                assert p.returncode!=0 and fail in p.stderr,(p.stdout,p.stderr)
                assert not out.exists()
                cases+=1;return None
            if p.returncode:
                log=out/"analysis.log"
                raise AssertionError((p.stdout,p.stderr,log.read_text()[-4000:] if log.exists() else ""))
            m=json.loads((out/"context.json").read_text())
            assert not m["physical_mapping_verified"]
            assert m["bank"]==bank and m["window"]==win
            assert m["state"]==("prepared" if "--prepare-only" in extra else "imported")
            for i,s in enumerate(m["segments"]):
                f=out/f"segment-{i}.bin"
                if s["kind"]=="rom-unresolved": assert not f.exists()
                else: assert len(f.read_bytes())==s["length"] and sha(f.read_bytes())==s["sha256"]
            cases+=1
            return m
        first=invoke("strict",extra=("--rom-spec",str(spec)))
        assert [s["kind"] for s in first["segments"]]==["window","rom-unresolved","rom-bytes"]
        assert first["segments"][0]["length"]==0xdf65
        assert first["page_sfr_hypothesis"] is None
        log=(d/"strict/analysis.log").read_text()
        assert "CODE:e000 size=16 initialized=false" in log and "CODE:f000 size=3 initialized=true" in log
        second=invoke("page",bank=1,extra=("--code-base","0x2000","--code-limit","0x100","--page-sfr","0xa0","--ack-page-hypothesis","--rom-spec",str(spec)))
        assert second["segments"][0]["start"]==0x2000
        assert second["page_sfr_hypothesis"]==0xa0 and second["profile"].endswith("pageA0-hypothesis")
        assert "CODE:2000 size=256" in (d/"page/analysis.log").read_text()
        assert first["context_sha256"]!=second["context_sha256"]
        for bank in (0,1):
            for win in (1,2):
                profile="standard" if win==1 else "jms56x-w2"
                m=invoke(f"bank{bank}w{win}",bank,win,profile,extra=("--prepare-only",))
                assert m["segments"][0]["length"]==({(0,1):44540,(1,1):10236}.get((bank,win),0xdf65))
        overlap=d/"overlap.json";overlap.write_text(json.dumps([{"start":16,"length":4,"source":"overlap"}]))
        invoke("overlap",extra=("--rom-spec",str(overlap),"--prepare-only"),fail="overlapping CODE intervals")
        bad=d/"bad.json";bad.write_text(json.dumps([{"start":0xf000,"length":3,"source":"wrong hash","file":"rom.bin","sha256":"0"*64}]))
        invoke("wronghash",extra=("--rom-spec",str(bad),"--prepare-only"),fail="ROM hash mismatch")
        invoke("badbounds",extra=("--code-base","0xfffe","--code-limit","0x100","--prepare-only"),fail="invalid 16-bit CODE interval")
        invoke("badack",extra=("--page-sfr","0xa0","--prepare-only"),fail="explicit acknowledgment")
        invoke("badprofile",win=1,extra=("--prepare-only",),fail="restricted to Window 2")
        assert spi.read_bytes()==raw and (d/"rom.bin").read_bytes()==rom
        print(f"SPARSE_CONTEXT_REGRESSION_PASS cases={cases}")
if __name__=="__main__":main()
