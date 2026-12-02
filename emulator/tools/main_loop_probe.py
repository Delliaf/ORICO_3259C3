"""Original 93C3 main-loop integration and EA5B software-writer probes."""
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
from emulator.storage.service_queue import enter,RETURN,ring,word
from emulator.storage.main_loop import initialize,select,return_to_loop,LOOP,ROOT,SERVICE,ROOT_CALLBACK,SERVICE_CALLBACK,TASK_NODES
from emulator.storage.ata import Request,IDENTIFY,SMART,READ_DMA_EXT,WRITE_DMA_EXT,WRITE_DMA_FUA_EXT,FLUSH_EXT,SET_FEATURES,UNC
from emulator.storage.media import ZERO
from emulator.tools.main_loop_service import MainLoopService,ROUTES
from emulator.tools.persistent_service import packet_for
from emulator.tools.taskfile_probe import HIGH

def loop_matrix(code):
    counts={'initializations':0,'turns':0,'replays':0,'instructions':0}
    # Original root initialization and registration, all EA5B values.
    for value in range(256):
        pool=(ROOT,SERVICE)
        b=Bus([Region(a,a+5,'node') for a in pool]+
              [Region(0xe79c,0xe79c,'event'),Region(0xe798,0xe799,'pending'),
               Region(0xea5b,0xea5b,'guard',reset=value,write_mask=0)])
        with CpuSession(code,bus=b,ie_map=()) as c:
            initialize(c)
            counts['initializations']+=1
            enter(c,0xa87e);r=c.run(128,breakpoints=(RETURN,))
            assert r['stop']=='breakpoint' and r['steps']==80
            assert ring(c,pool)==(ROOT,SERVICE) and word(b,SERVICE)==SERVICE_CALLBACK
            s=c.snapshot();c.restore(replace(s,pc=LOOP))
            initial=c.snapshot()
            def run():
                assert select(c,pool)==(SERVICE,SERVICE_CALLBACK)
                steps=return_to_loop(c)
                if value:
                    assert steps==4 and ring(c,pool)==(SERVICE,ROOT)
                else:
                    # Actual idle handler AADD removes current E792.
                    assert steps==110 and ring(c,pool)==(ROOT,) and b.values[0xe79c]==0
                assert select(c,pool)==(ROOT,ROOT_CALLBACK)
                assert return_to_loop(c)==1
                return steps+51
            n=run();after=c.snapshot();c.restore(initial)
            assert run()==n and c.snapshot()==after
            counts['turns']+=2;counts['replays']+=1;counts['instructions']+=n
    return counts

def writer_matrix(code):
    # Exact software writer prefixes only: no inferred USB transfer or
    # subsequent peripheral work. The branch at 28C5 is part of original code.
    counts={'set':0,'skip':0,'clear':0,'replays':0}
    for v,selector in itertools.product((0,8,255),(0,1,2,127,128,255)):
        b=Bus([Region(0xd816,0xd816,'explicit input',reset=v,write_mask=0),
               Region(0xea5b,0xea5b,'guard',reset=0x5a)])
        with CpuSession(code,bus=b,ie_map=(),service_queue=True,service_dispatch=True) as c:
            st=c.snapshot();regs=bytearray(st.sfr);regs[0x1b]=selector
            c.restore(replace(st,sfr=bytes(regs)));enter(c,0x28c5)
            initial=c.snapshot()
            def run():
                r=c.run(32,breakpoints=(0x28d4,0x28ee))
                assert r['stop']=='breakpoint',r
                if v&8:
                    assert c.pc==0x28d4 and b.values[0xea5b]==selector|0x80
                    assert [(t[2],t[3]) for t in b.trace if t[1]=='write']==[(0xea5b,selector|0x80)]
                    return 'set'
                assert c.pc==0x28ee and b.values[0xea5b]==0x5a
                assert not any(t[1]=='write' for t in b.trace)
                return 'skip'
            k=run();after=c.snapshot();c.restore(initial)
            assert run()==k and c.snapshot()==after
            counts[k]+=1;counts['replays']+=1
    for v in range(256):
        b=Bus([Region(0xea5b,0xea5b,'guard',reset=v)])
        with CpuSession(code,0x4e1a,bus=b) as c:
            initial=c.snapshot()
            def run():
                r=c.run(4,breakpoints=(0x4e1f,))
                assert r['stop']=='breakpoint' and r['steps']==3 and b.values[0xea5b]==0
                assert [(t[2],t[3]) for t in b.trace if t[1]=='write']==[(0xea5b,0)]
                return r
            r=run();after=c.snapshot();c.restore(initial)
            assert run()==r and c.snapshot()==after
            counts['clear']+=1;counts['replays']+=1
    return counts

def sequence(code,w2,route,failure,guard):
    with MainLoopService(code,w2,route) as s:
        rows=[];waits=0;guard_waits=0
        x=bytes([0x42])*512;y=bytes([0x73])*512
        def snapshot():
            return (s.cpu.snapshot(),s.lab.snapshot(),s.phase,s.pending,s.commands,tuple(s.events))
        def save(label,port,out,want=None):
            assert out['kind']=='local-response' and out['result'].ok
            if want is not None:assert out['result'].data==want
            assert out['serial']==len(rows) and s.commands==len(rows)+1
            assert s.phase=='idle' and s.cpu.pc==LOOP and ring(s.cpu,s.pool)==(ROOT,)
            assert s.bus.values[0xe79c]==0
            if rows:
                assert all(out[k]>rows[-1][k] for k in ('w1_tick','w2_tick','scheduler_tick'))
            assert s.lab.cpu.pc==0xcf3e
            rows.append({'label':label,'port':port,**{k:v for k,v in out.items() if k!='result'},
                         'data_sha256':hashlib.sha256(out['result'].data).hexdigest()})
        def issue(label,port,req,want=None,**timing):
            nonlocal waits,guard_waits
            peer=s.media[1-port].snapshot();before=s.lab.snapshot()
            out=s.issue(req,port,**timing)
            if out['kind']=='wait':
                assert s.poll()==out and s.lab.snapshot()==before
                assert ring(s.cpu,s.pool) in ((ROOT,SERVICE),(SERVICE,ROOT))
                try:s.issue(Request(IDENTIFY),1-port)
                except ValueError:pass
                else:raise AssertionError('overwrote waiting packet')
                if out['guard']:
                    guard_waits+=1;s.observe_guard(0);out=s.poll()
                if out['kind']=='wait':
                    waits+=1;assert s.lab.snapshot()==before
                    out=s.poll(ready=True)
            assert s.media[1-port].snapshot()==peer
            if out['kind']=='fault':return out
            save(label,port,out,want)
            return out
        req=Request(WRITE_DMA_EXT,HIGH,data=x)
        bad=bytearray(packet_for(req,route,0));bad[508]^=1
        before=snapshot()
        assert s.issue(req,0,raw=bytes(bad))=={'kind':'host-crc-rejected'} and snapshot()==before
        if guard:s.observe_guard(guard)
        issue('write-cached',0,req)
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
        assert s.bus.values[0xd40b]==0xa5 and s.bus.values[0xe799]==1 and s.bus.values[0xe787]==1 and s.bus.values[0xe79c]==1
        assert ring(s.cpu,s.pool)==(SERVICE,route[2],ROOT)
        before=snapshot()
        for attempt in (lambda:s.issue(Request(IDENTIFY),0),lambda:s.poll()):
            try:attempt()
            except ValueError:pass
            else:raise AssertionError('faulted session accepted work')
            assert snapshot()==before
        return {'route':route[0].entry,'rows':rows,'waits':waits,'guard_waits':guard_waits,
                'fault':f['fault'],'fault_result':f['result'].detail,'failure':failure,
                'loop_turns':sum(e[0]=='turn' for e in s.events),
                'external_entries':sum(e[0]=='external-entry' for e in s.events),
                'external_ready':sum(e[0]=='external-ready' for e in s.events),
                'successes':len(rows),'serial':s.lab.scheduler.serial,'w1_tick':s.bus.tick,
                'w2_tick':s.lab.cpu.bus.tick,'scheduler_tick':s.lab.scheduler.tick}

def compare(image):
    if image.digest!=BASELINE:raise ValueError('baseline required')
    code=CodeMap.image_view(image,0,1);rows=[]
    loops=loop_matrix(code);writers=writer_matrix(code)
    for bank,route,failure,guard in itertools.product((0,1),ROUTES,('unc','timeout'),(0,255)):
        w2=CodeMap.image_view(image,bank,2)
        r=sequence(code,w2,route,failure,guard)
        rows.append(r|{'bank':bank,'guard':guard})
    return {'baseline_sha256':image.digest,'loop_matrix':loops,'guard_writers':writers,'sessions':len(rows),
            'successful_commands':sum(r['successes'] for r in rows),
            'entry_waits':sum(r['waits'] for r in rows),
            'guard_waits':sum(r['guard_waits'] for r in rows),
            'loop_turns':sum(r['loop_turns'] for r in rows),
            'external_entries':sum(r['external_entries'] for r in rows),
            'faulted_commands':len(rows),'rows':rows,'hardware_validated':False,'transport_complete':False}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--out',type=Path,required=True)
    a=p.parse_args(argv);r=compare(parse(read_source(a.image),BASELINE))
    with a.out.open('x') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print('PASS:',{k:v for k,v in r.items() if k not in ('rows','baseline_sha256')})
    return 0
if __name__=='__main__':raise SystemExit(main())
