"""4 TB virtual disk integrity witness for the existing bounded booted service.

No physical disk or firmware modification. Sparse files, explicit existing
request/response fixture, original W1 logical boot and separate W2 handler.
Tests address preservation around the 32-bit LBA boundary and last sector.
"""
import argparse
import itertools
import json
from pathlib import Path
import tempfile
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest
from emulator.tools.startup import BootObservations,LOOP
from emulator.tools.booted_service import BootedService,ROUTES
from emulator.storage.file_media import FileMedia
from emulator.storage.media import ZERO
from emulator.storage.ata import Request,IDENTIFY,WRITE_DMA_EXT,WRITE_DMA_FUA_EXT,READ_DMA_EXT,FLUSH_EXT,IDNF

CAPACITY=(4_000_000_000_000//512,4_000_000_000_000//512-8)
BOUNDARY=1<<32
LABELS=('low','before32','at32','after32','last')
def addresses(p):
    return (0,BOUNDARY-1,BOUNDARY,BOUNDARY+1,CAPACITY[p]-1)
def pattern(p,index):
    # Every port and sector has a distinct full-sector deterministic value.
    return bytes((0x20+16*p+index,))*512

def exercise(raw,root,bank,route_index,victim):
    route=ROUTES[route_index]
    disks=tuple(FileMedia(root/str(p),CAPACITY[p],name=f'large-hdd-{p}',create=True) for p in (0,1))
    try:
        with BootedService(raw,BootObservations(config='original-page',uart_ticks=1),route,bank,
                    b9_observation=1 if route_index==0 else None,media_pair=disks) as s:
            counts={'successful':0,'waits':0,'reads':0,'writes':0,'identify':0,'flushes':0}
            def issue(req,p,want=None,**timing):
                peer=disks[1-p].snapshot()
                out=s.issue(req,p,**timing)
                if out['kind']=='wait':
                    before=s.lab.snapshot()
                    assert s.poll()==out and s.lab.snapshot()==before
                    counts['waits']+=1
                    out=s.poll(ready=True)
                assert disks[1-p].snapshot()==peer
                if out['kind']=='fault':return out
                assert out['kind']=='local-response' and out['result'].ok
                assert out['serial']==counts['successful'] and s.cpu.pc==LOOP and s._idle_ring()
                counts['successful']+=1
                if want is not None:assert out['result'].data==want
                return out
            assert s.boot_result['steps']==27955 and s.stack_base==0x5f
            for p in (0,1):
                d=issue(Request(IDENTIFY),p)['result'].data
                assert len(d)==512 and sum(d)%256==0
                assert int.from_bytes(d[200:208],'little')==CAPACITY[p]
                # Existing setup defaults to rotation 0 on port1; no HDD
                # classification inference from this path.
                counts['identify']+=1
                for i,a in enumerate(addresses(p)):
                    issue(Request(WRITE_DMA_EXT if i==1 else WRITE_DMA_FUA_EXT,a,data=pattern(p,i)),p)
                    counts['writes']+=1
                issue(Request(FLUSH_EXT),p);counts['flushes']+=1
                for i,a in enumerate(addresses(p)):
                    issue(Request(READ_DMA_EXT,a),p,pattern(p,i));counts['reads']+=1
                disks[p].power_loss();disks[p].power_on()
                for i,a in enumerate(addresses(p)):
                    issue(Request(READ_DMA_EXT,a),p,pattern(p,i));counts['reads']+=1
            old=disks[victim].snapshot()
            out=issue(Request(WRITE_DMA_FUA_EXT,CAPACITY[victim],data=b'Z'*512),victim)
            assert out['kind']=='fault' and out['result'].error==IDNF
            assert out['result'].detail=='bounds' and disks[victim].snapshot()==old
            assert s.phase=='faulted' and out['serial']==counts['successful']
            before=(s.cpu.snapshot(),s.lab.snapshot(),tuple(s.events))
            try:s.issue(Request(READ_DMA_EXT,0),1-victim)
            except ValueError:pass
            else:raise AssertionError('terminal fault accepted new work')
            assert before==(s.cpu.snapshot(),s.lab.snapshot(),tuple(s.events))
            result={'bank':bank,'route':route_index,'victim':victim,**counts,
                    'terminal_bounds_faults':1,'w1_tick':s.bus.tick,'w2_fixture_tick':s.lab.cpu.bus.tick}
    finally:
        for m in disks:m.close()
    for p in (0,1):
        with FileMedia(root/str(p),CAPACITY[p],name=f'large-hdd-{p}') as m:
            for i,a in enumerate(addresses(p)):assert m.read(a)==pattern(p,i)
            assert m.read(1)==ZERO
    result.update(reopened_sector_checks=12,alias_checks=2)
    return result

def compare(raw,work):
    rows=[]
    for bank,route,victim in itertools.product((0,1),range(len(ROUTES)),(0,1)):
        with tempfile.TemporaryDirectory(prefix='large-booted-',dir=work) as tmp:
            rows.append(exercise(raw,Path(tmp),bank,route,victim))
    n=len(rows)//2
    assert [{k:v for k,v in x.items() if k!='bank'} for x in rows[:n]]==[{k:v for k,v in x.items() if k!='bank'} for x in rows[n:]]
    return {'baseline_sha256':BASELINE,'abi':15,'cases':len(rows),'capacities':CAPACITY,
            'rows':rows,'totals':{k:sum(r[k] for r in rows) for k in ('successful','waits','reads','writes','identify','flushes','terminal_bounds_faults','reopened_sector_checks','alias_checks')},
            'matrix_sha256':digest(rows),'hardware_validated':False,
            'scope':'original W1 booted service with separate W2 IRQ fixture; sparse virtual HDDs; no physical geometry or transport qualification'}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path)
    p.add_argument('--out',required=True,type=Path);a=p.parse_args()
    if a.out.exists():p.error('new report required')
    r=compare(verify_baseline(a.image),a.out.resolve().parent)
    with a.out.open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print('Large booted witness:',r['cases'],'cases;',r['totals'])

if __name__=='__main__':main()

