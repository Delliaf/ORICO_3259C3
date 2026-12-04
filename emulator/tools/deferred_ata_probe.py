"""Original deferred ATA entry gates and full request-to-result experiments.

Callbacks are invoked explicitly using the original selected IRAM14:15 value.
Physical peripheral scheduling, returned fields, DMA and CRC remain fixtures.
"""
import argparse
import ctypes as C
from dataclasses import replace
import hashlib
import itertools
import json
from pathlib import Path
import subprocess
import tempfile
from emulator.memory.spi import BASELINE,parse,read_source
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region
from emulator.storage.service_queue import enter,RETURN
from emulator.storage.integrity import finalize
from emulator.storage.ata import IDENTIFY,SMART,READ_DMA_EXT
from emulator.tools.completion_probe import lifecycle,ROUTES,POOL,REFERENCE_BLOB

class Decision(C.Structure):
    _fields_=[('next',C.c_uint16),('status',C.c_uint8),('scheduled',C.c_uint8)]

def probe(code,path,first,second,busy,flag,ref):
    group=2+path
    entry=0xa340 if path==0 else 0xa51c
    deferred=0x74dc if path==0 else 0x6f4b
    copy=0x74ef if path==0 else 0x6f61
    bus=Bus([Region(0xd400,0xd5ff,'packet'),
             Region(0xe787,0xe79d,'event fixture'),
             Region(0xfc84,0xfc85,'length fixture'),
             Region(0xfd1b,0xfd1b,'gate',reset=first if path==0 else 0),
             Region(0xfd11,0xfd11,'gate',reset=second),
             Region(0xf75b,0xf75b,'gate',reset=second),
             Region(0xeb36,0xeb36,'deferred',reset=flag),
             Region(0xec84,0xec84,'deferred',reset=flag)])
    bus.inject(((0xe799,1),(0xd409,group),(0xd40a,3),(0xd40c,1),(0xd40b,0xa5)))
    with CpuSession(code,bus=bus,service_readback=0xbb,service_integrity=True,service_gate=True,
                    service_queue=True,service_dispatch=True,service_deferred=True,ie_map=()) as cpu:
        s=cpu.snapshot();regs=bytearray(s.sfr)
        regs[0x39]=first;regs[0x44]=regs[0x45]=busy
        cpu.restore(replace(s,sfr=bytes(regs)));enter(cpu,0x99a2,packet=0xd400)
        initial=cpu.snapshot()
        def run():
            rr=cpu.run(512,breakpoints=(RETURN,))
            assert rr['stop']=='breakpoint' and cpu.state()['iram'][0x14:0x16]==entry.to_bytes(2,'big')
            enter(cpu,entry)
            r=cpu.run(512,breakpoints=(RETURN,0x8272))
            assert r['stop']=='breakpoint',r
            decision=ref(path,first,second,busy)
            if decision.status:
                assert cpu.pc==0x8272 and bus.values[0xd40b]==4
                st=cpu.state();sp=st['sfr'][1];ret=int.from_bytes(st['iram'][sp-1:sp+1],'little')
                f=finalize(cpu,0xd400,stream=b'\x11\x22\x33\x44',return_pc=ret,stack_pointer=sp)
                tail=cpu.run(128,breakpoints=(RETURN,)) if cpu.pc!=RETURN else None
                assert (tail is None or tail['stop']=='breakpoint') and bus.values[0xe799]==0
                kind='entry-error'
            elif decision.scheduled:
                assert cpu.pc==RETURN and decision.next==deferred
                assert cpu.state()['iram'][0x14:0x16]==deferred.to_bytes(2,'big')
                assert cpu.state()['sfr'][0x75]==(15 if path==0 else 4)
                enter(cpu,deferred)
                dr=cpu.run(512,breakpoints=(RETURN,copy))
                assert dr['stop']=='breakpoint' and cpu.pc==(RETURN if flag else copy),dr
                kind='deferred-busy' if flag else 'copy-ready'
            else:
                assert cpu.pc==RETURN and cpu.state()['iram'][0x14:0x16]==entry.to_bytes(2,'big')
                kind='entry-busy'
            if kind!='entry-error':
                assert bus.values[0xd40b]==0xa5 and bus.values[0xe799]==1 and bus.values[0xe787]==1
            return {'kind':kind,'entry_steps':r['steps'],'dispatch_steps':rr['steps']}
        out=run();after=cpu.snapshot();cpu.restore(initial)
        assert run()==out and cpu.snapshot()==after
        return out

def compare(image,reference):
    if image.digest!=BASELINE:raise ValueError('baseline required')
    source=reference.read_bytes()
    if hashlib.sha1(b'blob '+str(len(source)).encode()+b'\0'+source).hexdigest()!=REFERENCE_BLOB:
        raise ValueError('W01 reference blob mismatch')
    code=CodeMap.image_view(image,0,1)
    counts={}
    with tempfile.TemporaryDirectory(prefix='orico-deferred-') as tmp:
        p=Path(tmp)/'reference.c';p.write_bytes(source);lib=Path(tmp)/'ref.so'
        subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-pedantic','-shared','-fPIC',str(p),'-o',str(lib)],check=True)
        ref=C.CDLL(str(lib)).jm_ata_service_gate
        ref.argtypes=[C.c_uint8]*4;ref.restype=Decision
        for path,first,second,busy,flag in itertools.product((0,1),(0,1,128,255),(0,1,128,255),(0,1,255),(0,1,255)):
            r=probe(code,path,first,second,busy,flag,ref)
            counts[r['kind']]=counts.get(r['kind'],0)+1
    chains=[]
    for bank,route,port,op,nodes in itertools.product((0,1),ROUTES,(0,1),(IDENTIFY,SMART,READ_DMA_EXT),((POOL[0],),(POOL[1],POOL[0]))):
        r=lifecycle(code,CodeMap.image_view(image,bank,2),route,0xd400,nodes,port,op,2,None,232,finish_integrity=True,from_request=True)
        assert r['local_status']==0 and r['fault'] is None
        chains.append(r|{'bank':bank,'nodes':list(nodes)})
    failures=[]
    for bank,route,port,failure in itertools.product((0,1),ROUTES,(0,1),('unc','timeout')):
        r=lifecycle(code,CodeMap.image_view(image,bank,2),route,0xd400,(POOL[0],),port,READ_DMA_EXT,2,failure,232,finish_integrity=True,from_request=True)
        assert r['actual_queue_retained'] and not r['response_generated'] and r['local_status']==0xa5
        failures.append(r|{'bank':bank})
    return {'baseline_sha256':image.digest,'reference_blob':REFERENCE_BLOB,'entry_cases':sum(counts.values()),'entry_counts':counts,
            'chains':chains,'failures':failures,'hardware_validated':False,'transport_complete':False}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--reference',type=Path,required=True);p.add_argument('--out',type=Path,required=True)
    a=p.parse_args(argv);r=compare(parse(read_source(a.image),BASELINE),a.reference)
    with a.out.open('x') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print('PASS:',r['entry_counts'],len(r['chains']),'request-to-ATA chains',len(r['failures']),'actual W2 failures retained')
    return 0
if __name__=='__main__':raise SystemExit(main())
