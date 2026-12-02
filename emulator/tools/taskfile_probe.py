"""Original W1 service copy -> virtual ATA -> original W2 ISR.

Separate immutable W1/W2 execution sessions joined by an explicitly configured
laboratory harness. No physical bank switch, trigger, port map or DMA inferred.
"""
import argparse
import ctypes as C
from dataclasses import replace
import hashlib
import itertools
import json
from pathlib import Path
import random
import subprocess
import tempfile
from emulator.memory.spi import BASELINE,parse,read_source
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region
from emulator.hardware.irq import IRQ,Interrupts
from emulator.hardware.events import Route,PeripheralLab
from emulator.storage.taskfile import F7,FD,capture,decode,submit
from emulator.storage.ata import (AtaDevice,DualPorts,Request,IDENTIFY,SMART,
    READ_DMA,READ_DMA_EXT,WRITE_DMA_FUA_EXT,FLUSH_EXT,SET_FEATURES,DSM,IDNF,UNC)
from emulator.storage.scheduler import Scheduler
from emulator.storage.media import Media,ZERO
from emulator.tools.event_probe import drive
from emulator.tools.irq_probe import RETURN

REFERENCE_BLOB='dee978445ea1f87b6adfb1c04d029e0ad88149ac'
CAPACITY=1<<44
HIGH=0x1122334455
PAYLOAD=bytes(range(256))*2

class ReferenceTask(C.Structure):
    _fields_=[('fields',C.c_uint8*11),('opcode',C.c_uint8)]

def packet(op,lba=0,count=1,feature=0,device=0x40):
    p=bytearray(32)
    p[0x12:0x16]=feature.to_bytes(2,'little')+count.to_bytes(2,'little')
    p[0x16:0x1c]=bytes((lba&255,(lba>>24)&255,(lba>>8)&255,
                        (lba>>32)&255,(lba>>16)&255,(lba>>40)&255))
    if device&0xf0==0xe0 and op==READ_DMA:
        p[0x17]=0
        device|=(lba>>24)&15
    p[0x1c]=device;p[0x1e]=op
    return bytes(p)

def cpu_copy(code,route,base,p,*,strict=False,replay=False):
    bus=Bus([Region(base,base+31,'explicit service packet',write_mask=0),
             Region(route.xdata,route.xdata+10,'W01 Phase22B.3 taskfile candidate')])
    bus.inject(tuple((base+i,v) for i,v in enumerate(p)))
    with CpuSession(code,route.entry,bus=bus,taskfile_latch=None if strict else route.sfr) as cpu:
        s=cpu.snapshot()
        ram=bytearray(s.iram);ram[0x1a:0x1c]=base.to_bytes(2,'big')
        cpu.restore(replace(s,iram=bytes(ram)))
        before=cpu.snapshot()
        if strict:
            r=cpu.run(512)
            assert r['stop']=='trap' and r['steps']==130
            f=r['last']
            assert (f['pc'],f['address'],f['write'],f['reason'])==(route.latch_pc,route.sfr,True,'unmodeled-sfr')
            return {'pc':f['pc'],'sfr':f['address'],'steps':r['steps']}
        t=capture(cpu,route,base)
        assert t.steps==131
        if replay:
            final=cpu.snapshot();cpu.restore(before)
            assert capture(cpu,route,base)==t and cpu.snapshot()==final
        return t

def setup(code,media_pair=None):
    if media_pair is None:
        a=Media(CAPACITY,name='p0',kind='hdd',trim=True)
        b=Media(CAPACITY,name='p1',kind='ssd',trim=True)
    else:
        if type(media_pair) is not tuple or len(media_pair)!=2 or any(not isinstance(m,Media) for m in media_pair):
            raise ValueError('explicit pair of virtual media required')
        a,b=media_pair
    sched=Scheduler(DualPorts(AtaDevice(a,rpm=5400),AtaDevice(b)))
    bus=Bus([Region(0x7000,0x7000,'explicit original ISR fixture',write_mask=0),
             Region(0x5004,0x5006,'explicit original ISR fixture',write_mask=0)])
    irq=Interrupts([IRQ(0x13,0,'p0'),IRQ(0x3b,0,'p1')])
    cpu=CpuSession(code,RETURN,bus=bus,irq=irq,ie_map=(('p0',2),('p1',3)))
    initial=cpu.snapshot()
    regs=bytearray(initial.sfr);regs[1]=0x6f;regs[0x28]=0x8c
    cpu.restore(replace(initial,sfr=bytes(regs)))
    routes=(Route(0,'p0',((0x7000,0),),((0x7000,1),),((0x7000,0x80),)),
            Route(1,'p1',((0x5004,0),(0x5005,0),(0x5006,0)),
                  ((0x5004,0),(0x5005,0),(0x5006,1)),
                  ((0x5004,2),(0x5005,0),(0x5006,0))))
    return PeripheralLab(cpu,sched,routes),a,b

def scenarios():
    # Input bytes originate in explicit fixture packets, not original USB.
    yield 'identify',packet(IDENTIFY),b'',Request(IDENTIFY)
    yield 'smart',packet(SMART,0xc24f00,feature=0xd0),b'',Request(SMART,0xc24f00,1,0xd0)
    yield 'read48',packet(READ_DMA_EXT,HIGH),b'',Request(READ_DMA_EXT,HIGH)
    yield 'read28',packet(READ_DMA,0x3455666,device=0xe0),b'',Request(READ_DMA,0x3455666)
    yield 'write-fua',packet(WRITE_DMA_FUA_EXT,HIGH),PAYLOAD,Request(WRITE_DMA_FUA_EXT,HIGH,1,0,PAYLOAD)
    yield 'flush',packet(FLUSH_EXT),b'',Request(FLUSH_EXT)
    yield 'cache-disable',packet(SET_FEATURES,feature=0x82),b'',Request(SET_FEATURES,0,1,0x82)
    dsm=HIGH.to_bytes(6,'little')+b'\x01\x00'+bytes(504)
    yield 'trim',packet(DSM,feature=1),dsm,Request(DSM,0,1,1,dsm)
    yield 'bounds',packet(READ_DMA_EXT,CAPACITY),b'',Request(READ_DMA_EXT,CAPACITY)
    yield 'unc',packet(READ_DMA_EXT,HIGH),b'',Request(READ_DMA_EXT,HIGH)
    yield 'timeout',packet(WRITE_DMA_FUA_EXT,HIGH),PAYLOAD,Request(WRITE_DMA_FUA_EXT,HIGH,1,0,PAYLOAD)

def chain(code,w2,route,base,port,mode,p,data,want):
    task=cpu_copy(code,route,base,p,replay=True)
    assert decode(task,data=data)==want
    e,a,b=setup(w2)
    disk,other=(a,b) if port==0 else (b,a)
    with e.cpu:
        if mode in ('read48','read28','trim'):
            disk.write(HIGH if mode!='read28' else want.lba,PAYLOAD,fua=True)
        if mode in ('flush','cache-disable'):disk.write(HIGH,PAYLOAD)
        if mode=='unc':disk.fail_next('read','uncorrectable')
        # Other drive sentinel must remain intact on all paths.
        other.write(HIGH,bytes([0xa7])*512,fua=True)
        before=e.snapshot()
        timing={'latency':None,'timeout':1} if mode=='timeout' else {'latency':1}
        def once():
            serial=submit(e.scheduler,task,port,0,data=data,**timing)
            reports=drive(e,1)
            c=next(x for x in e.scheduler.completions() if x.serial==serial)
            if mode in ('bounds','unc','timeout'):
                assert not c.result.ok and reports[-1]['reason']=='unmodeled-xdata'
                expected=IDNF if mode=='bounds' else UNC if mode=='unc' else None
                assert c.result.error==expected and c.result.detail==('bounds' if mode=='bounds' else 'uncorrectable' if mode=='unc' else 'timeout')
                assert e.cpu.irq.active==[f'p{port}'] and serial not in e.retired
                if mode=='timeout':assert disk.read(HIGH)==ZERO
            else:
                assert c.result.ok and reports[-1].get('event')=='irq-return'
                assert reports[-1]['pc']==(0x7447 if port==0 else 0x6f1e)
                e.take(port,0,serial)
                if mode=='identify':
                    assert len(c.result.data)==512 and sum(c.result.data)%256==0
                    assert int.from_bytes(c.result.data[434:436],'little')==(5400 if port==0 else 1)
                if mode=='smart':assert len(c.result.data)==512 and sum(c.result.data)%256==0
                if mode in ('read48','read28'):assert c.result.data==PAYLOAD
                if mode in ('write-fua','flush','cache-disable'):
                    disk.power_loss();disk.power_on()
                    assert disk.read(HIGH)==PAYLOAD
                if mode=='trim':assert disk.read(HIGH)==ZERO
                if mode=='cache-disable':assert not disk.cache
            assert other.read(HIGH)==bytes([0xa7])*512
            return {'mode':mode,'port':port,'opcode':task.opcode,'lba':want.lba,'count':want.count,
                    'copy_steps':task.steps,'w2_transitions':len(reports),'status':c.result.status,
                    'error':c.result.error,'detail':c.result.detail,
                    'payload_sha256':hashlib.sha256(c.result.data).hexdigest(),
                    'last_pc':reports[-1]['pc'],'stop':reports[-1]['reason'],
                    'fault_address':reports[-1]['address']}
        r=once();final=e.snapshot();e.restore(before)
        assert once()==r and e.snapshot()==final
        return r|{'replay':True,'copy_route':route.entry,'packet_base':base}

def compare(image,reference):
    if image.digest!=BASELINE:raise ValueError('baseline required')
    source=reference.read_bytes()
    if hashlib.sha1(b'blob '+str(len(source)).encode()+b'\0'+source).hexdigest()!=REFERENCE_BLOB:
        raise ValueError('W01 reference blob mismatch')
    code=CodeMap.image_view(image,0,1)
    rng=random.Random(22);n=steps=0;strict=[]
    with tempfile.TemporaryDirectory(prefix='orico-taskfile-') as tmp:
        root=Path(tmp);src=root/'reference.c';src.write_bytes(source);lib=root/'reference.so'
        subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-pedantic',
                        '-shared','-fPIC',str(src),'-o',str(lib)],check=True)
        c=C.CDLL(str(lib)).jm_service_taskfile
        c.argtypes=[C.POINTER(C.c_uint8)];c.restype=ReferenceTask
        for route,base in itertools.product((F7,FD),(0xd200,0xd400)):
            strict.append(cpu_copy(code,route,base,packet(IDENTIFY),strict=True)|{'base':base})
            for feature in range(256):
                p=bytearray(rng.randrange(256) for _ in range(32))
                p[0x12]=feature;p[0x1e]=(0xb0,0x2f,0xec,0x25,0,255)[feature%6]
                expected=c((C.c_uint8*32).from_buffer_copy(p))
                t=cpu_copy(code,route,base,bytes(p))
                assert (t.fields,t.opcode)==(bytes(expected.fields),expected.opcode)
                n+=1;steps+=t.steps
    rows=[]
    for bank,route,base,port in itertools.product((0,1),(F7,FD),(0xd200,0xd400),(0,1)):
        w2=CodeMap.image_view(image,bank,2)
        for args in scenarios():
            rows.append(chain(code,w2,route,base,port,*args)|{'w2_bank':bank})
    return {'baseline_sha256':image.digest,'reference_blob':REFERENCE_BLOB,'w1_bank':0,
            'strict_stops':strict,'copy_comparisons':n,'copy_instructions':steps,
            'chain_cases':len(rows),'chains':rows,'hardware_validated':False,
            'scope':'original W1 copy and W2 handler, harness joins separate windows and supplies packet/port/data; candidate taskfile decode, not physical SATA or USB'}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('image',type=Path);p.add_argument('--reference',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True)
    a=p.parse_args(argv);r=compare(parse(read_source(a.image),BASELINE),a.reference)
    with a.out.open('x') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print('PASS:',r['copy_comparisons'],'copy comparisons;',r['copy_instructions'],'copy instructions;',r['chain_cases'],'original W1/virtual ATA/W2 chains')
    return 0
if __name__=='__main__':raise SystemExit(main())
