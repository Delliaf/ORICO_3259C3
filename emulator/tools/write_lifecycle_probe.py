"""Original service request write/durability experiments on virtual media.

Each packet is executed in a fresh bounded firmware session, with persistent
media shared between requests. Outbound sector data is an explicit harness
input; not a reconstructed firmware DMA or USB data-out transfer.
"""
import argparse
from contextlib import ExitStack
import hashlib
import itertools
import json
from pathlib import Path
import tempfile
from emulator.memory.spi import BASELINE,parse,read_source
from emulator.memory.code_map import CodeMap
from emulator.storage.ata import Request,WRITE_DMA_EXT,WRITE_DMA_FUA_EXT,FLUSH_EXT,READ_DMA_EXT,SET_FEATURES,ABRT
from emulator.storage.media import Media,ZERO
from emulator.storage.file_media import FileMedia
from emulator.tools.completion_probe import lifecycle,ROUTES,POOL
from emulator.tools.taskfile_probe import HIGH,CAPACITY

def sector(v):return bytes((v,))*512

def sequence(code,w2,route,port,backend,root):
    pair=[]
    def create(i,create=True):
        kw=dict(name=f'virtual-{i}',kind='hdd' if i==0 else 'ssd',trim=True)
        return FileMedia(root/f'port{i}',CAPACITY,create=create,**kw) if backend=='file' else Media(CAPACITY,**kw)
    rows=[];cycles=0
    try:
        for i in range(2):pair.append(create(i))
        def disk():return pair[port]
        def peer():return pair[1-port]
        a,b,c=HIGH,HIGH+1,HIGH+2
        old=sector(0x11);new=sector(0x22);fua=sector(0x33);other=sector(0xa7);dirty=sector(0xa8)
        disk().write(a,old,fua=True)
        disk().write(b,old,fua=True)
        peer().write(a,other,fua=True);peer().write(b,dirty)
        peer_initial=peer().snapshot()
        def issue(label,op,lba=0,data=b'',feature=0,fault=None):
            req=Request(op,lba,1,feature,data)
            mode=2 if op==READ_DMA_EXT else 0
            before=disk().snapshot()
            r=lifecycle(code,w2,route,0xd400,(POOL[0],),port,op,mode,fault,232 if mode else 0,
                        finish_integrity=True,from_request=True,media_pair=tuple(pair),request=req,reset_after=fault is None)
            assert peer().snapshot()==peer_initial
            if fault:
                assert r['actual_queue_retained'] and not r['response_generated'] and r['local_status']==0xa5
                assert r['ata_error']==(None if fault=='timeout' else ABRT)
                assert r['ata_detail']==('timeout' if fault=='timeout' else 'io-error')
                after=disk().snapshot()
                assert (after.durable,after.dirty,after.cache,after.online)==(before.durable,before.dirty,before.cache,before.online)
            else:assert r['local_status']==0 and r['ata_status']==0x50 and r['ata_error']==0
            rows.append({'label':label,'result':r})
            return r
        def read(label,lba,want):
            r=issue(label,READ_DMA_EXT,lba)
            assert r['data_sha256']==hashlib.sha256(want).hexdigest()
        def cycle():
            nonlocal cycles
            if backend=='file':
                disk().close();pair[port]=create(port,False)
            else:disk().power_loss();disk().power_on()
            cycles+=1
            assert peer().snapshot()==peer_initial
        issue('volatile-write',WRITE_DMA_EXT,a,new)
        assert dict(disk().snapshot().dirty)[a]==new and dict(disk().snapshot().durable)[a]==old
        read('volatile-visible',a,new);cycle();read('volatile-lost',a,old)
        issue('cached-write',WRITE_DMA_EXT,a,new)
        issue('flush',FLUSH_EXT);assert not disk().snapshot().dirty
        cycle();read('flushed-survives',a,new)
        issue('unrelated-dirty',WRITE_DMA_EXT,b,new)
        issue('fua-write',WRITE_DMA_FUA_EXT,a,fua)
        assert dict(disk().snapshot().dirty)=={b:new}
        cycle();read('fua-survives',a,fua);read('fua-does-not-flush-other-lba',b,old)
        issue('cached-before-disable',WRITE_DMA_EXT,b,new)
        issue('cache-disable',SET_FEATURES,feature=0x82)
        assert not disk().cache and not disk().snapshot().dirty
        issue('write-cache-disabled',WRITE_DMA_EXT,c,new)
        cycle();read('disable-flushed',b,new);read('cache-off-write-survives',c,new)
        issue('cache-enable',SET_FEATURES,feature=2)
        assert disk().cache
        issue('dirty-before-failed-flush',WRITE_DMA_EXT,b,fua)
        disk().fail_next('flush','io-error')
        issue('failed-flush',FLUSH_EXT,fault='flush-error')
        assert disk().snapshot().dirty==((b,fua),)
        disk().fail_next('flush','io-error')
        issue('failed-disable-cache',SET_FEATURES,feature=0x82,fault='flush-error')
        assert disk().cache and disk().snapshot().dirty==((b,fua),)
        disk().fail_next('write','io-error')
        issue('failed-fua',WRITE_DMA_FUA_EXT,a,new,fault='write-error')
        issue('timed-out-write',WRITE_DMA_EXT,a,new,fault='timeout')
        cycle();read('failed-flush-not-durable',b,new);read('failed-write-unchanged',a,fua)
        assert peer().snapshot()==peer_initial
        # Power loss of the peer is a separate explicit operation: its
        # unflushed write was never committed by the other port's FLUSH/FUA.
        if backend=='file':
            peer().close();pair[1-port]=create(1-port,False)
        else:peer().power_loss();peer().power_on()
        assert peer().read(a)==other and peer().read(b)==ZERO
        return {'backend':backend,'port':port,'route':route[0].entry,'power_cycles':cycles,
                'successful_commands':sum(not r['result'].get('failure') for r in rows),
                'failed_commands':sum(bool(r['result'].get('failure')) for r in rows),'rows':rows}
    finally:
        if backend=='file':
            for m in pair:m.close()

def compare(image):
    if image.digest!=BASELINE:raise ValueError('baseline required')
    code=CodeMap.image_view(image,0,1);rows=[]
    with tempfile.TemporaryDirectory(prefix='orico-write-') as tmp:
        for n,(bank,route,port,backend) in enumerate(itertools.product((0,1),ROUTES,(0,1),('memory','file'))):
            root=Path(tmp)/str(n);root.mkdir(mode=0o700)
            r=sequence(code,CodeMap.image_view(image,bank,2),route,port,backend,root)
            rows.append(r|{'bank':bank})
    return {'baseline_sha256':image.digest,'sequences':len(rows),
            'successful_commands':sum(r['successful_commands'] for r in rows),
            'failed_commands':sum(r['failed_commands'] for r in rows),
            'power_cycles':sum(r['power_cycles'] for r in rows),'rows':rows,
            'hardware_validated':False,'transport_complete':False}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--out',type=Path,required=True)
    a=p.parse_args(argv);r=compare(parse(read_source(a.image),BASELINE))
    with a.out.open('x') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print('PASS:',{k:v for k,v in r.items() if k not in ('rows','baseline_sha256')})
    return 0
if __name__=='__main__':raise SystemExit(main())
