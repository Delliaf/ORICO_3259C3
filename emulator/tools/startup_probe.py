"""Original logical reset, full W1 startup and booted service experiments.

W2 startup is deliberately separate; no claim that the two CODE views are
physically independent processors, or that the original USB data path works.
"""
import argparse
from dataclasses import asdict,replace
import hashlib
import itertools
import json
from pathlib import Path
from emulator.tools.startup import W1Boot,BootObservations,CONFIG_PC,LOOP
from emulator.tools.booted_service import BootedService,ROUTES,BACKGROUND
from emulator.memory.spi import BASELINE,parse,read_source
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region
from emulator.storage.main_loop import ROOT,SERVICE
from emulator.storage.service_queue import ring,word
from emulator.storage.ata import Request,IDENTIFY,SMART,READ_DMA_EXT,WRITE_DMA_EXT,WRITE_DMA_FUA_EXT,FLUSH_EXT,SET_FEATURES,UNC
from emulator.storage.media import ZERO
from emulator.tools.taskfile_probe import HIGH

# W2 observed setup latches; no later status inference.
W2_RW=(0x700a,0x700b,0x7007,0x6348,0x0001,0x5082,0x7072,0x70f3)
W2_WR=(0x714d,0x7165,0x714e,0x716c,0x7c06,0x701a,0x701b,0x7018,
       0x7054,0x7055,0x7056,*range(0xc,0x10),*range(0x5004,0x5008),*range(0x18,0x1c))

def result_row(lab,result):
    st=lab.cpu.state();b=lab.bus
    return {'stop':result['stop'],'pc':result['pc'],'steps':lab.instructions,
            'last':result['last'],'sp':st['sfr'][1],'ie':st['sfr'][0x28],
            'uart_tx':sum(e[0]=='uart-tx' for e in lab.events),
            'uart_completions':sum(e[0]=='uart-complete' for e in lab.events),
            'config_transferred':lab.transferred,
            'cpu_xdata_writes':sum(t[1]=='write' and t[4]=='ok' for t in b.trace),
            'external_xdata_bytes':sum(t[1]=='event' for t in b.trace)}

def w1_success(raw,variant,delay):
    obs=BootObservations(variant=variant,config='original-page',uart_ticks=delay)
    with W1Boot(raw,obs) as lab:
        prefix=lab.run(stops=(CONFIG_PC,))
        assert prefix['stop']=='breakpoint' and not lab.transferred
        assert lab.cpu.pc==CONFIG_PC and lab.cpu.state()['sfr'][1]==0x61
        writes=[t for t in lab.bus.trace if t[1]=='write' and 0xd000<=t[2]<=0xefff and t[4]=='ok']
        assert [(t[2],t[3]) for t in writes[:8192]]==[(a,0) for a in range(0xd000,0xf000)]
        initial=lab.snapshot()
        def finish():
            r=lab.run()
            assert r['stop']=='breakpoint' and lab.cpu.pc==LOOP
            st=lab.cpu.state()
            assert st['sfr'][1]==0x5f and st['sfr'][0x28]==5 and st['sfr'][0x26]==0xb4
            assert ring(lab.cpu,(ROOT,BACKGROUND,SERVICE,0xea91,0xec20))==(ROOT,BACKGROUND)
            assert word(lab.bus,SERVICE)==0xabf1 and word(lab.bus,0xea91)==0xa747 and word(lab.bus,0xec20)==0xa4f5
            assert st['iram'][0x18:0x1a]==b'\xe8\xd4'
            assert lab.transferred and lab.pending_tx is None
            row=result_row(lab,r)
            assert row['uart_tx']==row['uart_completions'] and row['external_xdata_bytes']==512
            # Actual two background/anchor turns, no synthetic stack.
            turns=[]
            for _ in range(2):
                start=lab.instructions
                assert lab.step()['reason']=='ok'
                rr=lab.run(256)
                assert rr['stop']=='breakpoint' and lab.cpu.state()['sfr'][1]==0x5f
                turns.append(lab.instructions-start)
            assert turns==[33,26]
            assert ring(lab.cpu,(ROOT,BACKGROUND,SERVICE,0xea91,0xec20))==(ROOT,BACKGROUND)
            return row|{'idle_turns':turns,'a6':st['sfr'][0x26],'replay':True}
        out=finish();after=lab.snapshot();lab.restore(initial)
        assert finish()==out and lab.snapshot()==after
        return out|{'variant':variant,'uart_ticks':delay,'prefix_steps':prefix['steps']}

def negatives(raw):
    rows=[]
    for label,obs,stops,budget,expected in (
        ('mode0',BootObservations(mode=0),(0x8a40,),30000,0x8a40),
        ('mode1',BootObservations(mode=1),(0x9a62,),30000,0x9a62),
        ('missing-config',BootObservations(),(0x635c,),30000,0x635c),
        ('wrong-selector',BootObservations(fbff=2,config='original-page'),(0x635c,),30000,0x635c),
        ('phy-check-failure',BootObservations(fa_a6=1,config='original-page',uart_ticks=1),(0x84d4,),40000,0x84d4),
        ('phy-check-peer-failure',BootObservations(fa_b3=1,config='original-page',uart_ticks=1),(0x84d4,),40000,0x84d4),
        ('uart-no-completion',BootObservations(config='original-page'),(LOOP,),27000,0x9d00),
        ('fb20-busy',BootObservations(fb20=1),(LOOP,),26000,0x8d67),
    ):
        with W1Boot(raw,obs) as lab:
            r=lab.run(budget,stops=stops)
            if label=='fb20-busy':
                assert r['stop']=='budget' and lab.cpu.pc in (0x8d64,0x8d67,0x8d68)
                assert not lab.transferred and not lab.events
            elif label=='uart-no-completion':
                assert r['stop']=='budget' and lab.cpu.pc==expected
                assert lab.transferred and sum(e[0]=='uart-tx' for e in lab.events)==1 and not any(e[0]=='uart-complete' for e in lab.events)
            else:
                assert r['stop']=='breakpoint' and lab.cpu.pc==expected,(label,r)
            if label.startswith('phy-check'):
                r=lab.run(32);assert r['stop']=='budget' and lab.cpu.pc==expected
            rows.append(result_row(lab,r)|{'case':label})
    # Explicit event delivery can be replayed while TX is pending.
    with W1Boot(raw,BootObservations(config='original-page',uart_ticks=7)) as lab:
        r=lab.run(stops=(0x9d00,))
        assert r['stop']=='breakpoint' and lab.pending_tx is not None
        before=lab.snapshot()
        def finish():
            r=lab.run(32,stops=(0x9d05,))
            assert r['stop']=='breakpoint' and lab.pending_tx is None
            return r
        r=finish();after=lab.snapshot();lab.restore(before)
        assert finish()==r and lab.snapshot()==after
    return rows

def w2_prefix(image,bank):
    # This profile is a separate logical CODE view, not a joined boot.
    b=Bus((Region(0x3000,0x4fef,'W2 observed zero-loop candidate RAM'),
           *(Region(a,a,'W2 explicit startup RMW latch') for a in W2_RW),
           *(Region(a,a,'W2 explicit startup write-only latch',readable=False) for a in W2_WR)))
    with CpuSession(CodeMap.image_view(image,bank,2),bus=b,ie_map=(),startup_latches='w2') as c:
        r=c.run(60000)
        st=c.state()
        assert r['stop']=='trap' and r['last']['pc']==0xc017 and r['last']['address']==0 and r['last']['write']
        assert st['sfr'][0x68]==2 and st['sfr'][0x0d]==0xf2 and st['sfr'][1]==0x75
        writes=[t for t in b.trace if t[1]=='write' and t[4]=='ok' and 0x3000<=t[2]<=0x4fef]
        assert [(t[2],t[3]) for t in writes[:8176]]==[(a,0) for a in range(0x3000,0x4ff0)]
        return {'bank':bank,'steps':r['steps'],'fault':r['last'],'e8':st['sfr'][0x68],'sp':st['sfr'][1]}

def service_sequence(raw,bank,route,failure):
    with BootedService(raw,BootObservations(config='original-page',uart_ticks=1),route,bank,b9_observation=1 if route==ROUTES[0] else None) as s:
        rows=[];waits=0;x=bytes([0x42])*512;y=bytes([0x73])*512
        assert s.boot_result['steps']==27955 and s.stack_base==0x5f
        def issue(label,port,req,want=None,**timing):
            nonlocal waits
            before=s.lab.snapshot();peer=s.media[1-port].snapshot()
            r=s.issue(req,port,**timing)
            if r['kind']=='wait':
                assert s.poll()==r and s.lab.snapshot()==before
                waits+=1;r=s.poll(ready=True)
            assert s.media[1-port].snapshot()==peer
            if r['kind']=='fault':return r
            assert r['kind']=='local-response' and r['result'].ok and r['serial']==len(rows)
            assert s.cpu.pc==LOOP and s.cpu.state()['sfr'][1]==0x5f and s._idle_ring()
            if want is not None:assert r['result'].data==want
            if rows:assert r['w1_tick']>rows[-1]['w1_tick'] and r['scheduler_tick']>rows[-1]['scheduler_tick']
            rows.append({'label':label,'port':port,**{k:v for k,v in r.items() if k!='result'},
                         'data_sha256':hashlib.sha256(r['result'].data).hexdigest()})
            return r
        issue('write-cached',0,Request(WRITE_DMA_EXT,HIGH,data=x))
        issue('peer-fua',1,Request(WRITE_DMA_FUA_EXT,HIGH,data=y),latency=3)
        issue('read-cached',0,Request(READ_DMA_EXT,HIGH),x)
        issue('flush',0,Request(FLUSH_EXT))
        issue('peer-dirty',1,Request(WRITE_DMA_EXT,HIGH+1,data=x))
        s.media[0].power_loss();s.media[0].power_on()
        issue('flushed-survives',0,Request(READ_DMA_EXT,HIGH),x)
        s.media[1].power_loss();s.media[1].power_on()
        issue('peer-fua-survives',1,Request(READ_DMA_EXT,HIGH),y)
        issue('peer-volatile-lost',1,Request(READ_DMA_EXT,HIGH+1),ZERO)
        issue('identify',0,Request(IDENTIFY))
        issue('smart',1,Request(SMART,0xc24f00,1,0xd0))
        issue('disable-cache',0,Request(SET_FEATURES,0,1,0x82))
        issue('cache-off-write',0,Request(WRITE_DMA_EXT,HIGH+2,data=x))
        s.media[0].power_loss();s.media[0].power_on()
        issue('cache-off-survives',0,Request(READ_DMA_EXT,HIGH+2),x)
        if failure=='unc':
            s.media[1].fail_next('read','uncorrectable')
            f=issue('fault',1,Request(READ_DMA_EXT,HIGH));assert f['result'].error==UNC
        else:
            f=issue('fault',0,Request(WRITE_DMA_FUA_EXT,HIGH+2,data=y),latency=None,timeout=2)
            assert f['result'].detail=='timeout' and s.media[0].read(HIGH+2)==x
        assert f['kind']=='fault' and f['serial']==len(rows) and s.phase=='faulted'
        assert set(ring(s.cpu,s.pool))==set(s.pool)
        assert s.bus.values[0xd40b]==0xa5 and all(s.bus.values[a]==1 for a in (0xe787,0xe799,0xe79c))
        assert s.cpu.pc==LOOP and s.cpu.state()['sfr'][1]==0x5f
        snap=(s.cpu.snapshot(),s.lab.snapshot(),tuple(s.events))
        try:s.issue(Request(IDENTIFY),0)
        except ValueError:pass
        else:raise AssertionError('faulted session accepted work')
        assert snap==(s.cpu.snapshot(),s.lab.snapshot(),tuple(s.events))
        return {'bank':bank,'route':route[0].entry,'boot_steps':s.boot_result['steps'],'successes':len(rows),
                'entry_waits':waits,'failure':failure,'fault':f['fault'],'rows':rows,
                'loop_turns':sum(e[0]=='turn' for e in s.events),
                'background_turns':sum(e[0]=='turn' and e[1]==BACKGROUND for e in s.events),
                'external_entries':sum(e[0]=='external-entry' for e in s.events),
                'final_w1_tick':s.bus.tick}

def compare(raw):
    image=parse(raw,BASELINE)
    success=[w1_success(raw,v,d) for v,d in itertools.product((0x60,0x62),(1,7))]
    denied=negatives(raw)
    w2=[w2_prefix(image,b) for b in (0,1)]
    services=[service_sequence(raw,b,r,f) for b,r,f in itertools.product((0,1),ROUTES,('unc','timeout'))]
    return {'baseline_sha256':image.digest,'w1_boots':success,'negative_boots':denied,'w2_prefixes':w2,
            'sessions':len(services),'successful_commands':sum(r['successes'] for r in services),
            'faulted_commands':len(services),'entry_waits':sum(r['entry_waits'] for r in services),
            'loop_turns':sum(r['loop_turns'] for r in services),'background_turns':sum(r['background_turns'] for r in services),
            'external_entries':sum(r['external_entries'] for r in services),'services':services,
            'hardware_validated':False,'transport_complete':False}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--out',type=Path,required=True)
    a=p.parse_args(argv);r=compare(read_source(a.image))
    with a.out.open('x') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print('PASS:',{k:v for k,v in r.items() if k not in ('services','w1_boots','negative_boots','w2_prefixes','baseline_sha256')})
    return 0
if __name__=='__main__':raise SystemExit(main())
