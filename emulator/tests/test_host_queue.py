"""Offline asynchronous host queue: independent expected outcome checks."""
from dataclasses import replace
from itertools import product
from unittest import TestCase
from emulator.storage.host_queue import HostQueue, Ticket
from emulator.storage.scheduler import QueueRejected
from emulator.storage.scsi import GOOD, CHECK, MEDIUM_READ, LBA_RANGE
from emulator.tests.test_dma_replay import fixture, block


class HostQueueTests(TestCase):
    def test_out_of_order_and_flush_barrier(self):
        for mapping, delayed_lun in product(((0,1),(1,0)), (0,1)):
            dma, media = fixture()
            q = HostQueue(dma, lun_to_port=mapping)
            peer = 1-delayed_lun
            a = q.submit(1, delayed_lun, 'write', lba=3, count=1, data=block(0xaa), latency=7)
            b = q.submit(2, delayed_lun, 'flush', latency=1)
            c = q.submit(3, delayed_lun, 'read', lba=3, count=1, latency=1)
            d = q.submit(4, peer, 'read', count=1, latency=2)
            q.advance(2)
            self.assertEqual(q.ready(), (d,))
            self.assertEqual(q.take(d).data, block(0x10+mapping[peer]))
            with self.assertRaises(QueueRejected):
                q.take(c)
            q.advance(5)
            self.assertEqual(q.ready(), (a,b,c))
            self.assertEqual(q.take(c).data, block(0xaa))
            self.assertEqual(q.take(a).status, GOOD)
            self.assertEqual(q.take(b).status, GOOD)
            m = media[mapping[delayed_lun]]
            m.power_loss(); m.power_on()
            self.assertEqual(m.read(3), block(0xaa))
            self.assertEqual(media[mapping[peer]].read(3), block(0))

    def test_fault_replay_and_stale_tickets(self):
        for mapping, victim, action in product(((0,1),(1,0)),(0,1),('abort','reset','disconnect','timeout')):
            dma, media = fixture()
            q = HostQueue(dma, lun_to_port=mapping)
            peer = 1-victim
            lost = q.submit(1,victim,'write',lba=3,count=1,data=block(0xa1),fua=True,latency=None,timeout=8)
            good = q.submit(2,peer,'write',lba=3,count=1,data=block(0xb2),fua=True,latency=3)
            read = q.submit(3,peer,'read',lba=3,count=1,latency=1)
            q.advance(1)
            start = q.snapshot()
            def finish(partitioned):
                if action=='abort': q.abort(lost)
                elif action=='reset': q.reset_lun(victim)
                elif action=='disconnect': q.disconnect(victim,power_loss=True)
                if partitioned:
                    for _ in range(10): q.advance(1)
                else: q.advance(10)
                expected={'abort':'aborted','reset':'port-reset','disconnect':'disconnected','timeout':'timeout'}[action]
                with self.assertRaises(QueueRejected):
                    q.submit(1,peer,'read',count=1)
                r = q.take(lost)
                self.assertEqual((r.status,r.detail,r.residual,r.data),(None,expected,512,b''))
                self.assertEqual(q.take(read).data,block(0xb2))
                self.assertEqual(q.take(good).status,GOOD)
                if action=='disconnect': q.reconnect(victim,power_on=True)
                self.assertEqual(media[mapping[victim]].read(3),block(0))
                self.assertEqual(media[mapping[peer]].read(3),block(0xb2))
                later=q.submit(1,victim,'read',lba=3,count=1)
                self.assertGreater(later.serial,lost.serial)
                q.advance()
                before=q.snapshot()
                for fn in (q.take,q.abort):
                    with self.assertRaises(QueueRejected): fn(lost)
                    self.assertEqual(q.snapshot(),before)
                self.assertEqual(q.take(later).data,block(0))
                return q.snapshot()
            end=finish(False)
            q.restore(start)
            self.assertEqual(finish(True),end)

    def test_rejections_atomic_and_errors_truthful(self):
        dma,media=fixture()
        q=HostQueue(dma)
        q.disconnect(0)
        before=q.snapshot()
        for kwargs,error in ((dict(lun=0),QueueRejected),(dict(lun=1,timeout=0),ValueError),
                             (dict(lun=1,data=b'x'),ValueError)):
            args=dict(tag=1,lun=1,operation='write',count=1,data=block(0x33))
            args.update(kwargs)
            with self.assertRaises(error): q.submit(**args)
            self.assertEqual(q.snapshot(),before)
        q.reconnect(0)
        media[0].fail_next('read','uncorrectable')
        a=q.submit(1,0,'read',count=1)
        b=q.submit(2,1,'read',lba=16,count=1)
        q.advance()
        for ticket,sense in ((a,MEDIUM_READ),(b,LBA_RANGE)):
            r=q.take(ticket)
            self.assertEqual((r.status,r.sense,r.data,r.residual),(CHECK,sense,b'',512))

    def test_snapshot_rejects_mismatched_owner_atomically(self):
        dma,_=fixture()
        q=HostQueue(dma)
        a=q.submit(1,0,'write',count=1,data=block(0x40),fua=True,latency=3)
        b=q.submit(2,1,'read',count=1)
        q.advance()
        start=q.snapshot()
        first,second=start.tasks
        for bad in (replace(start,tasks=(first,)),replace(start,tasks=(first,first,second)),
                    replace(start,tasks=(replace(first,lun=1),second)),
                    replace(start,tasks=(replace(first,fua=False),second)),
                    replace(start,tasks=(replace(first,count=2),second)),
                    replace(start,tasks=(replace(first,ticket=Ticket(a.tag,b.serial)),second)),
                    replace(start,identity=((1,0),4,2))):
            with self.assertRaises(ValueError):q.restore(bad)
            self.assertEqual(q.snapshot(),start)
        self.assertEqual(q.take(b).data,block(0x11))
        q.advance(2)
        self.assertEqual(q.take(a).status,GOOD)
        end=q.snapshot()
        q.restore(start)
        q.advance(2)
        self.assertEqual(q.take(a).status,GOOD)
        self.assertEqual(q.take(b).data,block(0x11))
        self.assertEqual(q.snapshot(),end)


    def test_file_backed_async_abrupt_exit(self):
        # Independent parent opens the same two virtual media after a real
        # child-process exit. Not a physical-drive power loss.
        import subprocess, sys, tempfile
        from pathlib import Path
        from emulator.storage.file_media import FileMedia
        child = """import os,sys
from pathlib import Path
from emulator.storage.file_media import FileMedia
from emulator.storage.ata import AtaDevice,DualPorts
from emulator.storage.scheduler import Scheduler
from emulator.storage.dma import DmaAdapter
from emulator.storage.host_queue import HostQueue
from emulator.storage.scsi import GOOD
root=Path(sys.argv[1])
victim=int(sys.argv[2])
mapping=tuple(map(int,sys.argv[3]))
peer=1-victim
media=[FileMedia(root/str(p),8,name=str(p),create=True) for p in (0,1)]
q=HostQueue(DmaAdapter(Scheduler(DualPorts(*(AtaDevice(m) for m in media))),memory_size=4096),lun_to_port=mapping)
def w(tag,lun,lba,value,fua,latency):
    return q.submit(tag,lun,'write',lba=lba,count=1,data=bytes([value])*512,fua=fua,latency=latency)
# Complete and consume durable FUA on each LUN.
a=w(1,0,0,0x10,True,2)
b=w(2,1,0,0x11,True,1)
q.advance(2)
assert q.ready()==(b,a)
assert q.take(a).status==q.take(b).status==GOOD
# Cache one write and schedule a flush behind it on the healthy LUN;
# the other LUN's pending write is aborted before either command executes.
a=w(1,peer,1,0x20+peer,False,4)
f=q.submit(2,peer,'flush',latency=1)
lost=w(3,victim,1,0x20+victim,True,None)
q.disconnect(victim,power_loss=True)
assert q.take(lost).status is None
q.advance(4)
assert q.ready()==(a,f)
# Deliberately leave the successful flush status unread.
assert q.take(a).status==GOOD
# Independent cached write after flush remains unflushed even though GOOD.
c=w(4,peer,2,0x30+peer,False,1)
q.advance()
assert q.take(c).status==GOOD
os._exit(0)
"""
        for victim,mapping in product((0,1),((0,1),(1,0))):
            with tempfile.TemporaryDirectory() as tmp:
                subprocess.run([sys.executable,'-B','-c',child,tmp,str(victim),''.join(map(str,mapping))],check=True,timeout=20)
                for lun,port in enumerate(mapping):
                    with FileMedia(Path(tmp)/str(port),8,name=str(port)) as m:
                        self.assertEqual(m.read(0,4),block(0x10+lun)+(block(0x20+lun) if lun!=victim else block(0))+bytes(1024))

    def test_completed_owner_retained_until_consumed(self):
        # A reset does not invent an abort for a previously completed task.
        for mapping,lun in product(((0,1),(1,0)),(0,1)):
            dma,media=fixture()
            q=HostQueue(dma,lun_to_port=mapping)
            t=q.submit(1,lun,'write',lba=4,count=1,data=block(0xd5),fua=True)
            q.advance()
            self.assertEqual(q.ready(),(t,))
            q.reset_lun(lun)
            self.assertEqual(q.ready(),(t,))
            start=q.snapshot()
            with self.assertRaises(QueueRejected): q.abort(t)
            with self.assertRaises(QueueRejected): q.submit(1,1-lun,'read',count=1)
            self.assertEqual(q.snapshot(),start)
            self.assertEqual(q.take(t).status,GOOD)
            self.assertEqual(media[mapping[lun]].read(4),block(0xd5))
            self.assertEqual(media[mapping[1-lun]].read(4),block(0))
            new=q.submit(1,1-lun,'read',lba=4,count=1)
            self.assertGreater(new.serial,t.serial)
            q.advance()
            self.assertEqual(q.take(new).data,block(0))

