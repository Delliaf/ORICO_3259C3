"""Crash/reopen durability witness for existing bounded booted service.

Original W1 logical boot and established W2 separate handler fixture.
Request ingress and event routing remain explicit laboratory observations.
Only freshly created SQLite virtual disks, never a device or user image.
"""
import argparse
import itertools
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest
from emulator.tools.startup import BootObservations,LOOP
from emulator.tools.booted_service import BootedService,ROUTES
from emulator.storage.file_media import FileMedia
from emulator.storage.media import ZERO
from emulator.storage.ata import Request,WRITE_DMA_EXT,WRITE_DMA_FUA_EXT,READ_DMA_EXT,FLUSH_EXT

def payload(p,n):
    return bytes((0x40+8*p+n,))*512

def child(raw,root,bank,route_index,victim):
    route=ROUTES[route_index]
    disks=tuple(FileMedia(root/str(p),32,name=f'booted-file-{p}',create=True) for p in (0,1))
    s=BootedService(raw,BootObservations(config='original-page',uart_ticks=1),route,bank,
                    b9_observation=1 if route_index==0 else None,media_pair=disks)
    assert s.boot_result['steps']==27955 and s.stack_base==0x5f
    successes=waits=0
    def issue(req,p,want=None,**timing):
        nonlocal successes,waits
        peer=disks[1-p].snapshot()
        out=s.issue(req,p,**timing)
        if out['kind']=='wait':
            before=s.lab.snapshot()
            assert s.poll()==out and s.lab.snapshot()==before
            waits+=1;out=s.poll(ready=True)
        assert disks[1-p].snapshot()==peer
        if out['kind']=='fault':return out
        assert out['kind']=='local-response' and out['result'].ok
        assert out['serial']==successes and s.cpu.pc==LOOP and s._idle_ring()
        if want is not None:assert out['result'].data==want
        successes+=1
        return out
    peer=1-victim
    issue(Request(WRITE_DMA_EXT,1,data=payload(victim,1)),victim)
    issue(Request(FLUSH_EXT),victim)
    issue(Request(WRITE_DMA_FUA_EXT,1,data=payload(peer,1)),peer)
    for p in (0,1):
        issue(Request(WRITE_DMA_EXT,2,data=payload(p,2)),p)
        issue(Request(READ_DMA_EXT,2),p,payload(p,2))
    fault=issue(Request(WRITE_DMA_FUA_EXT,1,data=payload(victim,3)),victim,latency=None,timeout=2)
    assert fault['kind']=='fault' and fault['result'].detail=='timeout'
    assert fault['serial']==successes and s.phase=='faulted'
    assert disks[victim].read(1)==payload(victim,1)
    before=(s.cpu.snapshot(),s.lab.snapshot(),tuple(s.events))
    try:s.issue(Request(READ_DMA_EXT,1),peer)
    except ValueError:pass
    else:raise AssertionError('faulted service accepted new work')
    assert before==(s.cpu.snapshot(),s.lab.snapshot(),tuple(s.events))
    print(json.dumps({'successes':successes,'waits':waits,'faults':1,
                      'faulted_service_rejects_work':True,'w1_tick':s.bus.tick,
                      'w2_fixture_tick':s.lab.cpu.bus.tick},sort_keys=True),flush=True)
    # No close(), flush(), power_loss() or Python cleanup is invoked.
    # This exits only the disposable child process after a completed or
    # explicitly failed modeled command, not during SQLite COMMIT.
    os._exit(0)

def compare(image,work):
    verify_baseline(image)
    rows=[]
    for bank,route,victim in itertools.product((0,1),range(len(ROUTES)),(0,1)):
        with tempfile.TemporaryDirectory(prefix='booted-crash-',dir=work) as tmp:
            root=Path(tmp)
            p=subprocess.run([sys.executable,'-B','-m','emulator.tools.booted_file_witness',
                              str(image),'--child',str(root),str(bank),str(route),str(victim)],
                             capture_output=True,text=True,timeout=120,check=True)
            out=json.loads(p.stdout)
            assert out['successes']==7 and out['faults']==1
            for port in (0,1):
                with FileMedia(root/str(port),32,name=f'booted-file-{port}') as m:
                    assert m.read(0,4)==ZERO+payload(port,1)+ZERO+ZERO
            rows.append({'bank':bank,'route':route,'victim':victim,**out,
                         'committed_sectors_retained':2,'volatile_sectors_absent':2,
                         'timed_out_overwrite_absent':True})
    n=len(rows)//2
    assert [{k:v for k,v in x.items() if k!='bank'} for x in rows[:n]]==[{k:v for k,v in x.items() if k!='bank'} for x in rows[n:]]
    return {'baseline_sha256':BASELINE,'abi':15,'cases':len(rows),
            'abrupt_child_exits':len(rows),'successful_commands':sum(x['successes'] for x in rows),
            'terminal_faults':sum(x['faults'] for x in rows),'rows':rows,
            'matrix_sha256':digest(rows),'hardware_validated':False,
            'scope':'existing original W1 booted service with separate W2 IRQ fixture and real child process exit; dedicated file-backed virtual media; no physical transport'}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path)
    p.add_argument('--out',type=Path);p.add_argument('--child',nargs=4)
    a=p.parse_args()
    if a.child is not None:
        if a.out is not None:p.error('child mode is exclusive')
        root,bank,route,victim=a.child
        child(verify_baseline(a.image),Path(root),int(bank),int(route),int(victim))
        raise AssertionError('child must exit')
    if a.out is None:p.error('--out required')
    if a.out.exists():p.error('new report required')
    r=compare(a.image.resolve(),a.out.resolve().parent)
    with a.out.open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print('Booted file witness:',r['cases'],'process exits;',r['successful_commands'],'successful commands;',r['terminal_faults'],'faults')

if __name__=='__main__':main()

