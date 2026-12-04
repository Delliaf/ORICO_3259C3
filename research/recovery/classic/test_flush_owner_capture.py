#!/usr/bin/env python3
"""Compose actual owner capture prefix with the verified original retirement fixture."""
import argparse, hashlib, json, pathlib
PIN='c9deb0ca33a1f73059396ac11b37221c99464f88'
def run(backup,root,harness):
    raw=harness.read_bytes();assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==PIN
    s=raw.decode()
    def edit(a,b):
        nonlocal s
        assert s.count(a)==1,a;s=s.replace(a,b)
    edit('def call(entry):','def call(entry,stop=0xffff):')
    edit('if c.pc==0xffff:break','if c.pc==stop:break')
    # Prefix is not a subroutine return: remove the synthetic frame on stop.
    edit('                assert c.get(0x81)==0x6f\n            call(0xa58d)', '''                if stop!=0xffff:
                    assert c.get(0x81)==0x71 and c.iram[0x70]==255 and c.iram[0x71]==255
                    c.put(0x81,0x6f)
                assert c.get(0x81)==0x6f
            # Capture initial hardware-selector projection using actual code.
            # This executes only 55D1..55E2, not the command admission body.
            c.put(0x40,0xff);c.put(0x43,0xff)
            for i in range(8):c.put(0x4a+i,0x30+i)
            m[0x780d]=(owner<<5)|0x1f
            call(0x55d1,0x55e4)
            assert c.get(0x40)==owner and c.get(0x43)==0x30+owner
            # Supply a different live observation only at the retirement fixture.
            m[0x780d]=(live<<5)|0x1f
            call(0xa58d)''')
    edit('c.get(0x40)==c.get(0x43)==owner','c.get(0x40)==owner and c.get(0x43)==0x30+owner')
    edit("'scope':'original A58D through B69E and B974 in seeded mode0 state; explicit ready input; no physical delivery, reachability, or patched image'", "'scope':'actual original capture prefix 55D1..55E2 then seeded retirement fixture; explicit observation change and synthetic call frame; not connected ingress or physical delivery'")
    ns={'__name__':'capture_fixture'};exec(compile(s,str(harness),'exec'),ns)
    return ns['run'](backup,root)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('backup','root','harness'):p.add_argument(arg,type=pathlib.Path)
    a=p.parse_args();print(json.dumps(run(a.backup,a.root,a.harness),indent=2,sort_keys=True))
