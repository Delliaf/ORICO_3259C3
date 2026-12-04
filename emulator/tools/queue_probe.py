"""Original service queue lifecycle, plus circular-list helper matrix.

The queue is shared in one original W1 CPU session for helper tests.
Service paths use explicit contexts and an injected successful/failed response
entry after the virtual ATA result and original W2 ISR. No physical selector,
DMA, queue initialization, or token producer is inferred.
"""
import argparse
from dataclasses import replace
import hashlib
import itertools
import json
from pathlib import Path
from emulator.memory.spi import BASELINE,parse,read_source
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region
from emulator.storage.taskfile import F7,FD,capture,submit
from emulator.storage.service_queue import INSERT,REMOVE,RETURN,ring,mutate,enter
from emulator.storage.readback import F7_RESPONSE,FD_RESPONSE,readback,apply_payload
from emulator.storage.ata import READ_DMA_EXT,IDENTIFY,SMART
from emulator.tools.taskfile_probe import packet,setup,HIGH,PAYLOAD
from emulator.tools.event_probe import drive

POOL=(0xe800,0xe810,0xe820,0xe830,0xea91,0xec20)
ROUTES=((F7,F7_RESPONSE,0xea91,(0xeb6f,0xeb29,0xf7ac,0xeaab,0xeb56,0xeb40,0xeb36),0x54,0x89c3,0x740a),
        (FD,FD_RESPONSE,0xec20,(0xec26,0xec83,0xfda5,0xec85,0xec84),0x41,0xabe1,0x76bc))
COMMON=0x8272

def seed(bus,nodes):
    values=[]
    for i,n in enumerate(nodes):
        values.extend((n+j,v) for j,v in enumerate(b'\x12\x34'+nodes[i-1].to_bytes(2,'big')+nodes[(i+1)%len(nodes)].to_bytes(2,'big')))
    bus.inject(tuple(values))

def init_cpu(code,bus,nodes,**kwargs):
    cpu=CpuSession(code,bus=bus,**kwargs)
    s=cpu.snapshot();ram=bytearray(s.iram);regs=bytearray(s.sfr)
    ram[0x2c:0x2e]=nodes[0].to_bytes(2,'big')
    regs[0x28]=0x80
    cpu.restore(replace(s,iram=bytes(ram),sfr=bytes(regs)))
    return cpu

def helper_matrix(code):
    counts={'insert':0,'remove':0,'guard':0,'replays':0,'instructions':0}
    # All orderings of up to four nodes out of a fixed four-node pool,
    # including cursor removal and singleton insertion.
    pool=POOL[:4]
    for size in range(1,5):
        for nodes in itertools.permutations(pool,size):
            for insert in (True,False):
                for node in pool:
                    bus=Bus([Region(n,n+5,'explicit node fixture') for n in pool]);seed(bus,nodes)
                    with init_cpu(code,bus,nodes,ie_map=()) as cpu:
                        initial=cpu.snapshot()
                        valid=(node not in nodes) if insert else (node in nodes and size>1)
                        if not valid:
                            try:mutate(cpu,pool,node,insert)
                            except ValueError:pass
                            else:raise AssertionError('unsafe mutation accepted')
                            assert cpu.snapshot()==initial
                            counts['guard']+=1
                            continue
                        steps=mutate(cpu,pool,node,insert);final=cpu.snapshot()
                        cpu.restore(initial)
                        assert mutate(cpu,pool,node,insert)==steps and cpu.snapshot()==final
                        counts['insert' if insert else 'remove']+=1
                        counts['replays']+=1;counts['instructions']+=steps
    # Mixed real service node addresses: two live nodes inserted, both
    # possible removal orders, preserve existing unrelated ring.
    for nodes in ((POOL[0],),(POOL[1],POOL[0])):
        for order in itertools.permutations(POOL[-2:]):
            for removal in itertools.permutations(POOL[-2:]):
                bus=Bus([Region(n,n+5,'explicit node fixture') for n in POOL]);seed(bus,nodes)
                with init_cpu(code,bus,nodes,ie_map=()) as cpu:
                    before=cpu.snapshot()
                    def run():
                        n=0
                        for q in order:n+=mutate(cpu,POOL,q,True)
                        for q in removal:n+=mutate(cpu,POOL,q,False)
                        assert ring(cpu,POOL)==nodes
                        return n
                    steps=run();after=cpu.snapshot();cpu.restore(before)
                    assert run()==steps and cpu.snapshot()==after
                    counts['insert']+=2;counts['remove']+=2
                    counts['replays']+=1;counts['instructions']+=steps
    return counts

def lifecycle(code,w2,route,base,nodes,port,op,mode,failure):
    copy,response,node,scratch,off,pending,fail_entry=route
    # Response fields overlap original taskfile destination. Explicit RAM
    # candidate only; the true device register semantics are not known.
    regions=[Region(base,base+511,'service packet'),
             Region(response.status,response.fields+8,'taskfile response candidate'),
             Region(0xfc84,0xfc85,'transfer length'),
             Region(response.staging,response.staging+511,'payload staging')]
    regions.extend(Region(a,a,'service scratch candidate') for a in scratch)
    # F7 local failure compares F705/F704. Supply explicitly; no selector meaning.
    if copy==F7:regions.append(Region(0xf704,0xf705,'failure compare candidate'))
    regions.extend(Region(n,n+5,'queue node fixture') for n in POOL)
    bus=Bus(regions);seed(bus,nodes)
    p=bytearray(512);p[:32]=packet(op,0xc24f00 if op==SMART else HIGH if op==READ_DMA_EXT else 0,feature=0xd0 if op==SMART else 0)
    p[13]=mode;p[14]=16;p[15]=240;p[11]=0xa5
    bus.inject(tuple((base+i,v) for i,v in enumerate(p)))
    with init_cpu(code,bus,nodes,ie_map=(),service_queue=True,taskfile_latch=copy.sfr,service_readback=response.final_sfr) as cpu:
        s=cpu.snapshot();regs=bytearray(s.sfr);regs[0x16]=1;regs[0x1a]=2;regs[0x1b]=3
        cpu.restore(replace(s,sfr=bytes(regs)));enter(cpu,copy.entry,packet=base)
        initial=cpu.snapshot()
        def issue():
            t=capture(cpu,copy,base)
            r=cpu.run(512,breakpoints=(RETURN,))
            assert r['stop']=='breakpoint' and r['last']['opcode']==0x22,r
            assert ring(cpu,POOL)==nodes[:1]+(node,)+nodes[1:]
            assert cpu.state()['iram'][off:off+2]==pending.to_bytes(2,'big')
            assert bus.values[response.mode]==mode and bus.values[scratch[-1]]==1
            assert cpu.state()['sfr'][0x28]==0x80
            # The original submission returns; no automatic ATA result or host status.
            assert bus.values[base+11]==0xa5
            return t,r
        t,r=issue();issued=cpu.snapshot();cpu.restore(initial)
        assert issue()==(t,r) and cpu.snapshot()==issued
        e,a,b=setup(w2)
        disk,other=(a,b) if port==0 else (b,a)
        with e.cpu:
            disk.write(HIGH,PAYLOAD,fua=True)
            other.write(HIGH,bytes([0xa7])*512,fua=True)
            if failure=='unc':disk.fail_next('read','uncorrectable')
            timing={'latency':None,'timeout':1} if failure=='timeout' else {'latency':1}
            serial=submit(e.scheduler,t,port,0,**timing)
            reports=drive(e,1)
            assert other.read(HIGH)==bytes([0xa7])*512
            if failure:
                result=next(c.result for c in e.scheduler.completions() if c.serial==serial)
                assert not result.ok and reports[-1]['reason']=='unmodeled-xdata'
                # No fabricated success or queue retirement while ISR blocked.
                assert serial not in e.retired and cpu.snapshot()==issued
                return {'route':copy.entry,'base':base,'port':port,'opcode':op,'mode':mode,
                        'failure':failure,'submit_steps':r['steps']+t.steps,
                        'w2_fault':reports[-1],'queue_retained':True,'result':result.detail}
            assert reports[-1].get('event')=='irq-return'
            result=e.take(port,0,serial).result;assert result.ok and len(result.data)==512
        # Explicit return boundary selected by harness, not actual token generation.
        bus.inject(((response.status,result.status),)+tuple((response.fields+i,v) for i,v in enumerate(t.fields[2:])))
        enter(cpu,response.entry,packet=base)
        before=cpu.snapshot()
        def finish():
            d,n=readback(cpu,response,base)
            if mode==2:assert apply_payload(cpu,response,base,d,result)==480
            last=cpu.run(512,breakpoints=(COMMON,))
            assert last['stop']=='breakpoint',last
            assert ring(cpu,POOL)==nodes
            assert bus.values[scratch[-1]]==0 and bus.values[scratch[2]]==0
            assert cpu.state()['sfr'][0x28]==0x80
            assert bus.values[base+11]==0
            if mode==2:assert bytes(bus.values[base+32+i] for i in range(480))==result.data[32:]
            return {'readback_steps':n,'cleanup_steps':last['steps'],
                    'packet_sha256':hashlib.sha256(bytes(bus.values[base+i] for i in range(512))).hexdigest()}
        out=finish();final=cpu.snapshot();cpu.restore(before)
        assert finish()==out and cpu.snapshot()==final
        return out|{'route':copy.entry,'base':base,'port':port,'opcode':op,'mode':mode,
                    'failure':None,'submit_steps':r['steps']+t.steps,'queue_retained':False}

def compare(image):
    if image.digest!=BASELINE:raise ValueError('baseline required')
    code=CodeMap.image_view(image,0,1)
    matrix=helper_matrix(code);rows=[]
    for bank,route,base,nodes,port in itertools.product((0,1),ROUTES,(0xd200,0xd400),((POOL[0],),(POOL[1],POOL[0])),(0,1)):
        w2=CodeMap.image_view(image,bank,2)
        for op,mode in itertools.product((IDENTIFY,SMART,READ_DMA_EXT),(0,2)):
            rows.append(lifecycle(code,w2,route,base,nodes,port,op,mode,None)|{'bank':bank})
        for failure in ('unc','timeout'):
            rows.append(lifecycle(code,w2,route,base,nodes,port,READ_DMA_EXT,0,failure)|{'bank':bank})
    return {'baseline_sha256':image.digest,'helper_matrix':matrix,'cases':len(rows),
            'successful_local_cleanup':sum(not r['failure'] for r in rows),
            'faulted_queue_retained':sum(bool(r['failure']) for r in rows),'rows':rows,
            'scope':'original W1 list/submit/readback/local cleanup, separate original W2 and virtual ATA, explicit response boundary; not physical queue/trigger/token/DMA or host completion',
            'hardware_validated':False}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--out',type=Path,required=True)
    a=p.parse_args(argv);r=compare(parse(read_source(a.image),BASELINE))
    with a.out.open('x') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print('PASS:',{k:v for k,v in r.items() if k not in ('rows','scope','baseline_sha256')})
    return 0
if __name__=='__main__':raise SystemExit(main())
