"""Original service-to-finalizer integration and 99A2 dispatch probes.
No physical invocation, CRC engine or USB transport is inferred.
"""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
from emulator.memory.spi import BASELINE,parse,read_source
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region
from emulator.storage.service_queue import enter,RETURN
from emulator.storage.integrity import finalize
from emulator.storage.ata import IDENTIFY,SMART,READ_DMA_EXT
from emulator.tools.completion_probe import lifecycle,ROUTES,POOL

def dispatcher(code,p,q,busy):
    bus=Bus([Region(0xe787,0xe791,'event fixture'),
             Region(0xe798,0xe79d,'response state fixture'),
             Region(0xfc84,0xfc85,'length fixture'),
             Region(0xd200,0xd3ff,'packet'),
             Region(0xd400,0xd5ff,'packet2')])
    bus.inject(((0xe799,p),(0xe798,q),(0xe787,busy)))
    with CpuSession(code,bus=bus,service_readback=0xbb,service_integrity=True,ie_map=()) as c:
        enter(c,0x99a2,packet=0xd200)
        before=c.snapshot()
        def run():
            r=c.run(512,breakpoints=(0x8272,RETURN))
            if not p and not q:
                assert r['stop']=='trap' and r['last']['pc']==0xa565 and r['last']['address']==0xe794
                return {'kind':'idle-trap','steps':r['steps'],'fault':r['last']}
            if busy:
                assert r['stop']=='breakpoint' and c.pc==RETURN and bus.values[0xe787]==busy
                assert bus.values[0xe799]==p and bus.values[0xe798]==q
                return {'kind':'busy-return','steps':r['steps']}
            base=0xd400 if p else 0xd200
            assert r['stop']=='breakpoint' and c.pc==0x8272
            st=c.state()
            assert st['iram'][0x1a:0x1c]==base.to_bytes(2,'big') and st['sfr'][1]==11
            assert st['iram'][10:12]==bytes.fromhex('89 7b')
            assert bus.values[base+11]==1 # zero opcode-group fixture, not ATA success
            state=1 if p else 2
            assert bus.values[0xe79d]==state and bus.values[0xe787]==1
            f=finalize(c,base,stream=b'\x11\x22\x33\x44',return_pc=0x7b89,stack_pointer=11)
            tail=c.run(128,breakpoints=(RETURN,))
            assert tail['stop']=='breakpoint' and c.state()['sfr'][1]==7
            assert bus.values[0xe799]==(0 if p else p) and bus.values[0xe798]==(q if p else 0)
            assert bus.values[0xe787]==0 and c.state()['iram'][0x14:0x16]==b'\x99\xa2'
            return {'kind':'response','base':base,'steps':r['steps'],'finalizer_steps':f['steps'],'tail_steps':tail['steps']}
        result=run();after=c.snapshot();c.restore(before)
        assert run()==result and c.snapshot()==after
        return result|{'e799':p,'e798':q,'busy':busy}

def compare(image):
    if image.digest!=BASELINE:raise ValueError('baseline required')
    code=CodeMap.image_view(image,0,1)
    chains=[]
    for bank,route,base,port,op,nodes in itertools.product((0,1),ROUTES,(0xd200,0xd400),(0,1),(IDENTIFY,SMART,READ_DMA_EXT),((POOL[0],),(POOL[1],POOL[0]))):
        r=lifecycle(code,CodeMap.image_view(image,bank,2),route,base,nodes,port,op,2,None,232,finish_integrity=True)
        assert r['local_status']==0 and r['fault'] is None and r['prefix_steps']==476
        chains.append(r|{'bank':bank,'nodes':list(nodes)})
    dispatches=[dispatcher(code,p,q,busy) for p,q,busy in itertools.product((0,1,255),(0,1,255),(0,1,255)) if p or q or not busy]
    return {'baseline_sha256':image.digest,'chains':chains,'dispatches':dispatches,
            'hardware_validated':False,'transport_complete':False}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--out',type=Path,required=True)
    a=p.parse_args(argv);r=compare(parse(read_source(a.image),BASELINE))
    with a.out.open('x') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print('PASS:',len(r['chains']),'service-finalizer chains;',len(r['dispatches']),'dispatcher cases')
    return 0
if __name__=='__main__':raise SystemExit(main())
