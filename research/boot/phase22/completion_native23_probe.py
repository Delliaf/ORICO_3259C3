#!/usr/bin/env python3
"""Replay W1 service/ring continuations on strict, unchanged ABI15.
Unknown SFRs are expected stop boundaries, never bypassed."""
import argparse,hashlib,json
from dataclasses import replace
from itertools import product
from pathlib import Path
from audit import load
from window1_codec import transform,verify_inner
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region
from emulator.storage.main_loop import initialize,select,return_to_loop,LOOP
from emulator.storage.service_queue import enter,RETURN,ring
BASE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
ZIP="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
PIN="9a2e11989e153f89d28786cb4c50614d361ae97a"
def case(code,f7,base,ctx,mode):
    task=0xea91 if f7 else 0xec20
    pool=(0xe7d9,0xe792,task)
    addresses=(0xe799,0xe798,0xe787,0xe79d,0xe79c,0xea5b,0xfd11,0xfd1b,0xf75b,
               0xfda5,0xec85,0xec84,0xec26,0xec83,0xec0f,0xfd98,0xfdfe,0xfd38,
               0xeb36,0xeb6f,0xeb29,0xf7ac,0xeaab,0xeb56,0xeb40,
               0xf704,0xf705,0xf709,0xf89f,0xf721,0xf9e0,0xf9f3)
    b=Bus([Region(a,a,'explicit logical fixture') for a in addresses]+
          [Region(base,base+511,'service packet'),Region(0xfd22,0xfd2c,'FD taskfile'),
           Region(0xf762,0xf76c,'F7 taskfile')]+[Region(n,n+5,'node') for n in pool])
    packet=bytearray(512);packet[9:14]=bytes((3 if f7 else 2,3,0xa5,ctx,mode))
    packet[0x1e]=0xec;packet[0x1f]=0x50
    b.inject(tuple((base+i,v) for i,v in enumerate(packet))+
             ((0xe799,int(base==0xd400)),(0xe798,int(base==0xd200)),(0xfd11,1),(0xf75b,1),(0xf704,1),(0xf705,ctx),(0xf9e0,1)))
    with CpuSession(code,bus=b,ie_map=(),service_queue=True,service_dispatch=True,service_readback=0xbb if f7 else 0xab,
                    service_integrity=True,service_gate=True,service_deferred=True,taskfile_latch=0xba if f7 else 0xaa) as c:
        initialize(c,task)
        s=c.snapshot();regs=bytearray(s.sfr);regs[0x39]=1;regs[0x28]=0x85
        c.restore(replace(s,sfr=bytes(regs)))
        enter(c,0xa87e);r=c.run(128,breakpoints=(RETURN,));assert r['stop']=='breakpoint',r
        s=c.snapshot();c.restore(replace(s,pc=LOOP))
        assert ring(c,pool)==(0xe7d9,0xe792)
        def tok(a):return int.from_bytes(c.state()['iram'][a:a+2],'big')
        def turn(node,cb,stop=None):
            assert select(c,pool)==(node,cb)
            if stop is None:return_to_loop(c)
            else:
                r=c.run(512,breakpoints=(stop,))
                assert r['stop']=='breakpoint',r
        for i,w in enumerate((0xa51c,0x6f4b,0x73f4) if f7 else (0xa340,0x74dc,0x76a6)):
            turn(0xe792,0xabf1);assert tok(0x14)==w
            if i<2:turn(0xe7d9,0xada0)
        turn(0xe7d9,0xada0)
        cb=0xa747 if f7 else 0xa4f5;off=0x54 if f7 else 0x41
        if not f7:
            turn(task,cb);assert tok(off)==0x83b0
            turn(0xe792,0xabf1);turn(0xe7d9,0xada0)
        assert select(c,pool)==(task,cb)
        if f7 and mode==0:
            return_to_loop(c);assert tok(off)==0xada9
            turn(0xe792,0xabf1,0x8272)
            assert b.values[base+11]==4 and task not in ring(c,pool)
            return {'route':'F7','mode':mode,'base':base,'context':ctx,'result':'failure cleanup reached 8272','steps':b.tick,'token':tok(off)}
        r=c.run(512)
        want=(0x89f1,0xb1,True) if f7 else (0x83b9,0xe1,False)
        assert r['stop']=='trap' and r['last']['reason']=='unmodeled-sfr' and (r['last']['pc'],r['last']['address'],r['last']['write'])==want,r
        assert b.values[base+11]==0xa5 and task in ring(c,pool)
        return {'route':'F7' if f7 else 'FD','mode':mode,'base':base,'context':ctx,'result':'strict trap','steps':b.tick,'pc':r['last']['pc'],'sfr':r['last']['address'],'write':r['last']['write'],'token':tok(off)}
def main():
    p=argparse.ArgumentParser();p.add_argument('baseline',type=Path);p.add_argument('output',type=Path);a=p.parse_args()
    assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(a.baseline);assert hashlib.sha256(raw).hexdigest()==BASE
    enc=raw[0x1000:0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3];c=transform(enc)
    assert verify_inner(c) and transform(c)==enc;c=c[:-4]
    rows=[case(c,f7,base,ctx,mode) for (f7,mode),base,ctx in product(((False,1),(True,1),(True,0)),(0xd200,0xd400),range(3))]
    out={'baseline_sha256':BASE,'emulator_pin':PIN,'cases':len(rows),'strict_traps':sum(x['result']=='strict trap' for x in rows),'rows':rows,'scope':'unmodified ABI15; explicit local service packet and status, no hardware transport; no trap bypass'}
    a.output.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print({k:v for k,v in out.items() if k!='rows'})
if __name__=='__main__':main()
