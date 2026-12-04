"""Persistent original W1/W2 execution with actual indirect callback thunk.

External receive/readiness and completion observations remain explicit.
The same native CPU objects, bus, scheduler and virtual media are retained.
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
from emulator.storage.service_queue import enter,RETURN,ring
from emulator.storage.ata import Request,IDENTIFY,SMART,READ_DMA_EXT,WRITE_DMA_EXT,WRITE_DMA_FUA_EXT,FLUSH_EXT,SET_FEATURES,UNC
from emulator.storage.media import ZERO
from emulator.tools.persistent_service import PersistentService,ROUTES,POOL,packet_for,DISPATCHER,DISPATCH_GUARD,CALLBACK
from emulator.tools.taskfile_probe import HIGH

def dispatcher_matrix(code):
    counts={'taken':0,'inhibited':0,'instructions':0}
    for target,value in itertools.product((CALLBACK,0xa340,0xa51c,0x74dc,0x6f4b),range(256)):
        b=Bus([Region(DISPATCH_GUARD,DISPATCH_GUARD,'explicit guard',reset=value,write_mask=0)])
        with CpuSession(code,bus=b) as c:
            s=c.snapshot();ram=bytearray(s.iram);ram[0x14:0x16]=target.to_bytes(2,'big')
            c.restore(replace(s,iram=bytes(ram)));enter(c,DISPATCHER)
            initial=c.snapshot()
            def run():
                r=c.run(16,breakpoints=(RETURN,target))
                assert r['stop']=='breakpoint'
                assert c.pc==(RETURN if value else target)
                assert r['steps']==(4 if value else 7)
                assert r['last']['pc']==(0xabff if value else 0xabfe)
                assert b.trace==[(1,'read',DISPATCH_GUARD,value,'ok')]
                return r
            r=run();after=c.snapshot();c.restore(initial)
            assert run()==r and c.snapshot()==after
            counts['inhibited' if value else 'taken']+=1;counts['instructions']+=r['steps']
    return counts

def sequence(code,w2,route,nodes,failure):
    with PersistentService(code,w2,route,nodes=nodes) as s:
        rows=[];waits=0;guards=0
        x=bytes([0x42])*512;y=bytes([0x73])*512
        def snapshot():
            return (s.cpu.snapshot(),s.lab.snapshot(),s.phase,s.pending,s.commands,tuple(s.events))
        def no_new(before):
            assert s.lab.snapshot()==before
        req=Request(WRITE_DMA_EXT,HIGH,data=x)
        bad=bytearray(packet_for(req,route,0));bad[508]^=1
        before=snapshot()
        assert s.issue(req,0,raw=bytes(bad))=={'kind':'host-crc-rejected'} and snapshot()==before
        s.observe_dispatch_guard(255)
        before=s.lab.snapshot()
        out=s.issue(req,0)
        assert out['kind']=='dispatch-wait' and s.poll()==out
        no_new(before);assert s.phase=='dispatch-wait'
        try:s.issue(Request(IDENTIFY),1)
        except ValueError:pass
        else:raise AssertionError('overwrote waiting packet')
        s.observe_dispatch_guard(0);guards+=2
        def save(label,port,out,expected=None):
            assert out['kind']=='local-response' and out['result'].ok
            if expected is not None:assert out['result'].data==expected
            assert out['serial']==len(rows) and s.commands==len(rows)+1
            assert s.phase=='idle' and s.handler()==CALLBACK and ring(s.cpu,POOL)==nodes
            if rows:
                assert all(out[k]>rows[-1][k] for k in ('w1_tick','w2_tick','scheduler_tick'))
            assert s.lab.cpu.pc==0xcf3e
            rows.append({'label':label,'port':port,**{k:v for k,v in out.items() if k!='result'},
                         'data_sha256':hashlib.sha256(out['result'].data).hexdigest()})
        save('write-cached',0,s.poll())
        def issue(label,port,req,want=None,**timing):
            nonlocal waits,guards
            peer=s.media[1-port].snapshot()
            before=s.lab.snapshot()
            r=s.issue(req,port,**timing)
            if r['kind']=='entry-wait':
                waits+=1;assert s.poll()==r
                no_new(before)
                assert ring(s.cpu,POOL)==nodes and s.bus.values[0xd40b]==0xa5
                # Both dispatcher inhibit and entry busy are distinct.
                s.observe_dispatch_guard(1)
                assert s.poll()['kind']=='entry-dispatch-wait'
                no_new(before);guards+=1
                s.observe_dispatch_guard(0)
                r=s.poll(ready_observation=True)
            assert s.media[1-port].snapshot()==peer
            if r['kind']=='fault':return r
            save(label,port,r,want)
            return r
        issue('peer-fua',1,Request(WRITE_DMA_FUA_EXT,HIGH,data=y),latency=3)
        issue('cached-visible',0,Request(READ_DMA_EXT,HIGH),x)
        issue('flush',0,Request(FLUSH_EXT))
        issue('fua',0,Request(WRITE_DMA_FUA_EXT,HIGH+1,data=y))
        issue('peer-dirty',1,Request(WRITE_DMA_EXT,HIGH+1,data=x))
        s.media[0].power_loss();s.media[0].power_on()
        issue('flushed-survives',0,Request(READ_DMA_EXT,HIGH),x)
        issue('fua-survives',0,Request(READ_DMA_EXT,HIGH+1),y)
        s.media[1].power_loss();s.media[1].power_on()
        issue('peer-volatile-lost',1,Request(READ_DMA_EXT,HIGH+1),ZERO)
        issue('peer-fua-survives',1,Request(READ_DMA_EXT,HIGH),y)
        issue('identify',1,Request(IDENTIFY))
        issue('smart',0,Request(SMART,0xc24f00,1,0xd0))
        issue('disable-cache',0,Request(SET_FEATURES,0,1,0x82))
        issue('cache-off-write',0,Request(WRITE_DMA_EXT,HIGH+2,data=x))
        s.media[0].power_loss();s.media[0].power_on()
        issue('cache-off-survives',0,Request(READ_DMA_EXT,HIGH+2),x)
        if failure=='unc':
            s.media[1].fail_next('read','uncorrectable')
            f=issue('fault',1,Request(READ_DMA_EXT,HIGH))
            assert f['result'].error==UNC
        else:
            f=issue('fault',0,Request(WRITE_DMA_FUA_EXT,HIGH+2,data=y),latency=None,timeout=2)
            assert f['result'].detail=='timeout' and s.media[0].read(HIGH+2)==x
        assert f['kind']=='fault' and s.phase=='faulted' and f['serial']==len(rows)
        assert s.bus.values[0xd40b]==0xa5 and s.bus.values[0xe799]==1 and s.bus.values[0xe787]==1
        assert ring(s.cpu,POOL)==nodes[:1]+(route[2],)+nodes[1:]
        before=snapshot()
        for attempt in (lambda:s.issue(Request(IDENTIFY),0),lambda:s.poll()):
            try:attempt()
            except ValueError:pass
            else:raise AssertionError('faulted session accepted work')
            assert snapshot()==before
        return {'route':route[0].entry,'nodes':list(nodes),'rows':rows,'waits':waits,'guard_waits':guards,
                'fault':f['fault'],'fault_result':f['result'].detail,'failure':failure,
                'callbacks':sum(e[0]=='callback' for e in s.events),
                'external_ready':sum(e[0]=='external-ready' for e in s.events),
                'successes':len(rows),'serial':s.lab.scheduler.serial,'w1_tick':s.bus.tick,
                'w2_tick':s.lab.cpu.bus.tick,'scheduler_tick':s.lab.scheduler.tick}

def compare(image):
    if image.digest!=BASELINE:raise ValueError('baseline required')
    code=CodeMap.image_view(image,0,1);rows=[]
    matrix=dispatcher_matrix(code)
    for bank,route,nodes,failure in itertools.product((0,1),ROUTES,((POOL[0],),(POOL[1],POOL[0])),('unc','timeout')):
        w2=CodeMap.image_view(image,bank,2)
        r=sequence(code,w2,route,nodes,failure)
        rows.append(r|{'bank':bank})
    return {'baseline_sha256':image.digest,'dispatcher':matrix,'sessions':len(rows),
            'successful_commands':sum(r['successes'] for r in rows),
            'entry_waits':sum(r['waits'] for r in rows),
            'guard_waits':sum(r['guard_waits'] for r in rows),
            'faulted_commands':len(rows),'rows':rows,'hardware_validated':False,'transport_complete':False}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--out',type=Path,required=True)
    a=p.parse_args(argv);r=compare(parse(read_source(a.image),BASELINE))
    with a.out.open('x') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print('PASS:',{k:v for k,v in r.items() if k not in ('rows','baseline_sha256')})
    return 0
if __name__=='__main__':raise SystemExit(main())
