"""Original W2 handlers driven by completed virtual ATA commands.

Explicit experimental routes: p0 -> 0013/7000, p1 -> 003B/5004..5006.
These are fixture choices, not physical port or IRQ mapping. Requests originate
in this harness; original instructions consume status only, not taskfile/DMA.
"""
import argparse
from dataclasses import replace
import hashlib
import json
from pathlib import Path
from emulator.memory.spi import BASELINE,parse,read_source
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region
from emulator.hardware.irq import IRQ,Interrupts
from emulator.hardware.events import Route,PeripheralLab
from emulator.storage.media import Media,ZERO
from emulator.storage.ata import AtaDevice,DualPorts,Request,WRITE_DMA_FUA_EXT,READ_EXT,FLUSH_EXT,UNC
from emulator.storage.scheduler import Scheduler,QueueRejected
from emulator.tools.irq_probe import RETURN

def setup(code):
    a=Media(16,name='p0',kind='hdd')
    b=Media(16,name='p1',kind='ssd',trim=True)
    s=Scheduler(DualPorts(AtaDevice(a,rpm=5400),AtaDevice(b)))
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
    return PeripheralLab(cpu,s,routes),a,b

def drive(e,want,limit=500):
    reports=[]
    for _ in range(limit):
        before=e.cpu.state()
        report=e.step();reports.append(report)
        if report['reason']!='ok':
            return reports
        if report.get('event')=='irq-entry':
            assert report['pc']==before['pc']
        if len(e.retired)==want:
            return reports
    raise AssertionError('diagnostic budget reached before expected event')

def digest(data):
    return hashlib.sha256(data).hexdigest()

def one(code,mode):
    e,a,b=setup(code)
    payload=bytes([0x56])*512
    with e.cpu:
        if mode=='parallel-success':
            t=e.submit(0,0,Request(WRITE_DMA_FUA_EXT,lba=2,data=payload),latency=1)
            b.write(3,payload,fua=True)
            u=e.submit(1,0,Request(READ_EXT,lba=3),latency=2)
            v=e.submit(0,1,Request(FLUSH_EXT),latency=1)
            start=e.snapshot()
            reports=drive(e,3)
            assert all(r['reason']=='ok' for r in reports)
            assert [r['pc'] for r in reports if r.get('event')=='irq-return']==[0x7447,0x7447,0x6f1e]
            assert a.read(2)==payload and b.read(3)==payload
            assert not e.cpu.irq.active and not e.cpu.irq.pending
            assert e.take(0,0,t).result.ok
            read=e.take(1,0,u)
            assert read.result.ok and read.result.data==payload
            assert e.take(0,1,v).result.ok
            summary={'case':mode,'returns':3,'read_sha256':digest(read.result.data),
                     'durable_write_sha256':digest(a.read(2))}
            final=e.snapshot()
            e.restore(start);again=drive(e,3)
            assert again==reports
            e.take(0,0,t);e.take(1,0,u);e.take(0,1,v)
            # Diagnostic read above is on media only and doesn't mutate state.
            assert e.snapshot()==final
        else:
            if mode=='ata-error':
                a.fail_next('read','uncorrectable')
                t=e.submit(0,0,Request(READ_EXT),latency=1)
                expected=(0x73b7,0x7018,False,UNC,'uncorrectable')
            elif mode=='timeout':
                t=e.submit(0,0,Request(WRITE_DMA_FUA_EXT,lba=2,data=payload),latency=None,timeout=1)
                expected=(0xdeb9,0x7008,True,None,'timeout')
            elif mode=='port1-error':
                b.fail_next('read','uncorrectable')
                t=e.submit(1,0,Request(READ_EXT),latency=1)
                expected=(0x6e83,0x5006,True,UNC,'uncorrectable')
            else:raise ValueError('unknown scenario')
            failed_port=1 if mode=='port1-error' else 0
            healthy=failed_port^1
            u=e.submit(healthy,1,Request(WRITE_DMA_FUA_EXT,lba=3,data=payload),latency=100,timeout=200)
            start=e.snapshot()
            reports=drive(e,1)
            f=reports[-1]
            assert (f['pc'],f['address'],f['write'],f['reason'])==(*expected[:3],'unmodeled-xdata'),f
            c=next(c for c in e.scheduler.completions() if c.serial==t)
            assert not c.result.ok and c.result.error==expected[3] and c.result.detail==expected[4]
            assert e.cpu.irq.active==[f'p{failed_port}']
            assert a.read(2)==ZERO
            try:e.take(failed_port,0,t)
            except QueueRejected:pass
            else:raise AssertionError('faulted ISR completion was retired')
            stopped=e.cpu.pc
            # Explicit peripheral advance while original CPU stays at a trap.
            e.advance(100)
            assert e.cpu.pc==stopped
            other=next(c for c in e.scheduler.completions() if c.serial==u)
            assert other.result.ok and (b if healthy else a).read(3)==payload
            assert f'p{healthy}' in e.cpu.irq.pending
            summary={'case':mode,'returns':0,'fault':f,'ata_status':c.result.status,
                     'ata_error':c.result.error,'ata_detail':c.result.detail,
                     'healthy_port':healthy,'healthy_durable_sha256':digest(payload)}
            final=e.snapshot()
            e.restore(start);again=drive(e,1);e.advance(100)
            assert again==reports and e.snapshot()==final
        return summary|{'cpu_transitions':len(reports),'event_log':[list(x) for x in e.events],
                        'replay':True}

def compare(image):
    if image.digest!=BASELINE:raise ValueError('baseline required')
    banks=[]
    for bank in (0,1):
        m=CodeMap.image_view(image,bank,2)
        rows=[one(m,mode) for mode in ('parallel-success','ata-error','timeout','port1-error')]
        banks.append({'bank':bank,'window':2,'cases':rows})
    assert banks[0]['cases']==banks[1]['cases']
    return {'baseline_sha256':image.digest,'banks':banks,'total_cases':8,
            'hardware_validated':False,'scope':'host-submitted ATA commands, synthetic routes, original IRQ execution only'}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('image',type=Path);p.add_argument('--out',type=Path,required=True)
    a=p.parse_args(argv);r=compare(parse(read_source(a.image),BASELINE))
    with a.out.open('x') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print('PASS:',r['total_cases'],'original-code cases')
    for x in r['banks'][0]['cases']:
        print(x['case'],x['cpu_transitions'],x['returns'],x.get('fault'),x.get('ata_detail'))
    return 0
if __name__=='__main__':raise SystemExit(main())
