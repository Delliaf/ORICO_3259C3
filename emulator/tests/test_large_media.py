"""Independent large-disk and failed-commit controls for virtual storage.

Only sparse memory or new temporary SQLite overlays. No physical devices.
"""
from contextlib import ExitStack
from itertools import product
from pathlib import Path
import sqlite3
import tempfile
import unittest
from emulator.storage.ata import AtaDevice,DualPorts,Request,IDENTIFY
from emulator.storage.media import Media,ZERO
from emulator.storage.file_media import FileMedia,FILENAME
from emulator.storage.scheduler import Scheduler
from emulator.storage.dma import DmaAdapter
from emulator.storage.host_queue import HostQueue
from emulator.storage.scsi import ScsiReference,GOOD,CHECK,LBA_RANGE

CAPACITY=(7812500000,7812499992)
BOUNDARY=1<<32
def block(n):return bytes((n,))*512
def rw(width,write,lba,count=1,fua=False):
    a=bytes((0x2a if write else 0x28,8 if fua else 0)) if width==10 else bytes((0x8a if write else 0x88,8 if fua else 0))
    return (a+lba.to_bytes(4,'big')+bytes(1)+count.to_bytes(2,'big')+bytes(1) if width==10 else
            a+lba.to_bytes(8,'big')+count.to_bytes(4,'big')+bytes(2))
def capacity16(n=32):return bytes((0x9e,0x10))+bytes(8)+n.to_bytes(4,'big')+bytes(2)
def fixture(media,mapping):
    devices=tuple(AtaDevice(m,rpm=5400+1800*p) for p,m in enumerate(media))
    dma=DmaAdapter(Scheduler(DualPorts(*devices)),memory_size=4096)
    return devices,dma,ScsiReference(dma,mapping)

class LargeMediaTests(unittest.TestCase):
    def test_capacity_rotation_and_boundary_alias(self):
        for mapping in ((0,1),(1,0)):
            media=tuple(Media(n,name=f'large-{p}',kind='hdd') for p,n in enumerate(CAPACITY))
            devices,dma,s=fixture(media,mapping)
            for lun in (0,1):
                p=mapping[lun];n=CAPACITY[p]
                identify=devices[p].execute(Request(IDENTIFY)).data
                self.assertEqual(int.from_bytes(identify[200:208],'little'),n)
                self.assertEqual(int.from_bytes(identify[434:436],'little'),5400+1800*p)
                self.assertEqual(sum(identify)%256,0)
                c10=s.execute(lun,bytes((0x25,))+bytes(9),direction='in',length=8)
                c16=s.execute(lun,capacity16(),direction='in',length=32)
                self.assertEqual(c10.data,bytes.fromhex('ffffffff00000200'))
                self.assertEqual(c16.data,(n-1).to_bytes(8,'big')+bytes.fromhex('00000200')+bytes(20))
                peer=media[1-p].snapshot()
                for addr,i in ((0,1),(1,2),(BOUNDARY-1,3),(BOUNDARY,4),(BOUNDARY+1,5),(n-1,6)):
                    # READ/WRITE(10) and (16) agree below 32-bit boundary.
                    width=10 if addr<BOUNDARY else 16
                    data=block(16*p+i)
                    w=s.execute(lun,rw(width,True,addr,1,True),direction='out',length=512,data=data)
                    self.assertEqual(w.status,GOOD)
                    for w in (10,16) if addr<BOUNDARY else (16,):
                        self.assertEqual(s.execute(lun,rw(w,False,addr),direction='in',length=512).data,data)
                payload=block(16*p+7)+block(16*p+8)+block(16*p+9)
                self.assertEqual(s.execute(lun,rw(16,True,BOUNDARY-1,3,True),direction='out',length=1536,data=payload).status,GOOD)
                self.assertEqual(s.execute(lun,rw(16,False,BOUNDARY-1,3),direction='in',length=1536).data,payload)
                self.assertEqual(media[p].read(0,2),block(16*p+1)+block(16*p+2))
                old=media[p].snapshot()
                for addr,count in ((n,1),(n-1,2)):
                    r=s.execute(lun,rw(16,True,addr,count,True),direction='out',length=count*512,data=block(255)*count)
                    self.assertEqual((r.status,r.sense,r.residual,r.data),(CHECK,LBA_RANGE,count*512,b''))
                    self.assertEqual(media[p].snapshot(),old)
                self.assertEqual(media[1-p].snapshot(),peer)
                media[p].power_loss();media[p].power_on()
                self.assertEqual(media[p].read(BOUNDARY-1,3),payload)
                self.assertEqual(media[p].read(n-1),block(16*p+6))
                self.assertEqual(media[p].read(0,2),block(16*p+1)+block(16*p+2))

    def test_failed_flush_quarantines_only_victim(self):
        for mapping,victim in product(((0,1),(1,0)),(0,1)):
            with self.subTest(mapping=mapping,victim=victim),tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);peer=1-victim
                victim_p=mapping[victim];peer_p=mapping[peer]
                with ExitStack() as stack:
                    media=tuple(stack.enter_context(FileMedia(root/str(p),n,name=f'large-file-{p}',create=True)) for p,n in enumerate(CAPACITY))
                    _,dma,_=fixture(media,mapping);q=HostQueue(dma,lun_to_port=mapping)
                    for lun in (0,1):
                        t=q.submit(1,lun,'write',lba=BOUNDARY,count=1,data=block(0x10+lun),fua=True)
                        q.advance();self.assertEqual(q.take(t).status,GOOD)
                    t=q.submit(1,victim,'write',lba=BOUNDARY,count=1,data=block(0x99))
                    q.advance();self.assertEqual(q.take(t).status,GOOD)
                    lock=sqlite3.connect(root/str(victim_p)/FILENAME,isolation_level=None)
                    try:
                        lock.execute('BEGIN IMMEDIATE')
                        a=q.submit(1,victim,'flush',latency=1)
                        b=q.submit(2,peer,'write',lba=CAPACITY[peer_p]-1,count=1,data=block(0xab),fua=True,latency=2)
                        c=q.submit(3,peer,'read',lba=CAPACITY[peer_p]-1,count=1,latency=1)
                        q.advance(3)
                        r=q.take(a)
                        self.assertEqual((r.status,r.detail,r.data),(None,'persistent-io-error',b''))
                        self.assertFalse(media[victim_p].online)
                        self.assertEqual(q.take(b).status,GOOD)
                        self.assertEqual(q.take(c).data,block(0xab))
                        self.assertTrue(media[peer_p].online)
                        self.assertFalse(q.ready())
                    finally:lock.close()
                with ExitStack() as stack:
                    media=tuple(stack.enter_context(FileMedia(root/str(p),n,name=f'large-file-{p}')) for p,n in enumerate(CAPACITY))
                    _,dma,s=fixture(media,mapping)
                    for lun in (0,1):
                        r=s.execute(lun,rw(16,False,BOUNDARY),direction='in',length=512)
                        self.assertEqual(r.data,block(0x10+lun))
                        self.assertEqual(media[mapping[lun]].read(0),ZERO)
                    self.assertEqual(media[peer_p].read(CAPACITY[peer_p]-1),block(0xab))
                    self.assertEqual(media[victim_p].read(CAPACITY[victim_p]-1),ZERO)

