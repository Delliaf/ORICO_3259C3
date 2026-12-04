#!/usr/bin/env python3
"""Synthetic SPI import regression; uses only hash-pinned E0 fixtures."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

def sha(data): return hashlib.sha256(data).hexdigest()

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
        image=d/"synthetic.bin";image.write_bytes(raw)
        archive=d/"synthetic.zip"
        def make_zip(path,second):
            with zipfile.ZipFile(path,"w") as z:
                z.writestr("orico_spi_1.bin",raw)
                z.writestr("orico_spi_2.bin",second)
                z.writestr("orico_header.bin",raw[:512])
        make_zip(archive,raw)
        importer=Path(__file__).with_name("import_spi.py").resolve()
        checks=0
        def invoke(source,out,bank,win,profile,expected=digest,prepare=True,fail=None):
            nonlocal checks
            args=[sys.executable,str(importer),str(source),"--emulator-root",str(root),"--ghidra",str(o.ghidra.resolve()),
                  "--out",str(out),"--bank",str(bank),"--window",str(win),"--profile",profile,"--expected-sha256",expected]
            if prepare: args+=["--prepare-only"]
            p=subprocess.run(args,capture_output=True,text=True,timeout=260)
            if fail:
                assert p.returncode!=0 and fail in p.stderr,(p.stdout,p.stderr)
                assert not out.exists()
            else:
                assert p.returncode==0,(p.stdout,p.stderr)
                m=json.loads((out/"manifest.json").read_text())
                b=(out/"window.bin").read_bytes()
                assert b[:4]==bytes([0x74,bank+2*(win-1),0x80,0xfe])
                assert m["window_sha256"]==sha(b) and not m["physical_mapping_verified"]
                assert m["bank"]==bank and m["window"]==win
                assert m["state"]==("prepared" if prepare else "imported")
            checks+=1
        for bank in (0,1):
            for win in (1,2):
                profile="standard" if win==1 else "jms56x-w2"
                invoke(image if bank==0 else archive,d/f"b{bank}w{win}",bank,win,profile)
        invoke(archive,d/"real-project",0,2,"jms56x-w2",prepare=False)
        invoke(image,d/"bad-hash",0,2,"standard",expected="0"*64,fail="SPI SHA-256 mismatch")
        corrupted=bytearray(raw);corrupted[0x10000]^=1
        bad=d/"bad.bin";bad.write_bytes(corrupted)
        invoke(bad,d/"bad-crc",0,2,"standard",expected=sha(corrupted),fail="outer CRC mismatch")
        mismatch=d/"mismatch.zip";make_zip(mismatch,bytes(corrupted))
        invoke(mismatch,d/"bad-zip",0,2,"standard",fail="independent dumps differ")
        invoke(image,d/"bad-profile",0,1,"jms56x-w2",fail="restricted to W2")
        assert image.read_bytes()==raw
        print(f"IMPORT_REGRESSION_PASS cases={checks}")
if __name__=="__main__": main()
