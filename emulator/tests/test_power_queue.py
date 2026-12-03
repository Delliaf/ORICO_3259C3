"""Source-only power lifecycle and data-preservation tests."""
from dataclasses import replace
from itertools import product
from pathlib import Path
import tempfile
import sqlite3
import unittest
from emulator.storage.power_queue import PowerQueue,PowerPolicy,DriveState
from emulator.storage.host_queue import HostQueue
from emulator.storage.scheduler import Scheduler,QueueRejected
from emulator.storage.ata import AtaDevice,DualPorts
from emulator.storage.dma import DmaAdapter
from emulator.storage.media import Media,ZERO
from emulator.storage.file_media import FileMedia,FILENAME
from emulator.storage.scsi import GOOD

def block(x):return bytes((x,))*512

def lab(mapping,policies,media=None):
    if media is None:
        media=tuple(Media(32,name=f'power-{i}') for i in (0,1))
    dma=DmaAdapter(Scheduler(DualPorts(*(AtaDevice(m,rpm=5400) for m in media))),memory_size=4096)
    return PowerQueue(HostQueue(dma,lun_to_port=mapping),policies)

class PowerQueueTests(unittest.TestCase):
    def assert_rejected(self,q,fn,*args,**kwargs):
        start=q.snapshot()
        with self.assertRaises(QueueRejected):fn(*args,**kwargs)
        self.assertEqual(q.snapshot(),start)

    def test_idle_only_after_completion_consumed_and_flush(self):
        for mapping,lun,delay in product(((0,1),(1,0)),(0,1),(1,3,7)):
            with self.subTest(mapping=mapping,lun=lun,delay=delay):
                p=tuple(PowerPolicy(4,3) if i==lun else PowerPolicy(None,3) for i in (0,1))
                q=lab(mapping,p)
                a=q.submit(1,lun,'write',lba=5,count=1,data=block(77),latency=delay)
                q.advance(delay+10)
                self.assertEqual(q.ready(),(a,))
                self.assertEqual(q.drives[lun],DriveState())
                self.assert_rejected(q,q.stop,lun)
                self.assertEqual(q.take(a).status,GOOD)
                self.assertTrue(q.media[lun].snapshot().dirty)
                q.advance(3)
                self.assertEqual(q.drives[lun],DriveState(idle=3))
                before=q.snapshot()
                q.advance()
                self.assertEqual(q.drives[lun].phase,'standby')
                self.assertFalse(q.media[lun].snapshot().dirty)
                self.assertEqual(q.media[lun].read(5),block(77))
                end=q.snapshot();q.restore(before);q.advance();self.assertEqual(q.snapshot(),end)
                self.assert_rejected(q,q.submit,1,lun,'read',lba=5,count=1)
                q.wake(lun);q.advance(2)
                self.assertEqual(q.drives[lun],DriveState('waking',wake=1))
                self.assert_rejected(q,q.submit,1,lun,'read',lba=5,count=1)
                q.advance();self.assertEqual(q.drives[lun],DriveState())
                a=q.submit(1,lun,'read',lba=5,count=1);q.advance()
                self.assertEqual(q.take(a).data,block(77))
                self.assertEqual(q.drives[1-lun],DriveState())
                self.assertEqual(q.media[1-lun].read(5),ZERO)

    def test_disabled_timer_and_manual_stop(self):
        for mapping,lun in product(((0,1),(1,0)),(0,1)):
            q=lab(mapping,(PowerPolicy(),PowerPolicy()))
            t=q.submit(1,lun,'write',lba=3,count=1,data=block(0x44))
            q.advance();self.assertEqual(q.take(t).status,GOOD)
            q.advance(2000)
            self.assertEqual(q.drives,[DriveState(),DriveState()])
            self.assertTrue(q.media[lun].snapshot().dirty)
            self.assertTrue(q.stop(lun));self.assertEqual(q.drives[lun].phase,'standby')
            self.assertFalse(q.media[lun].snapshot().dirty)
            q.disconnect(lun,power_loss=True)
            q.reconnect(lun,power_on=True)
            t=q.submit(1,lun,'read',lba=3,count=1);q.advance()
            self.assertEqual(q.take(t).data,block(0x44))
            self.assertEqual(q.drives[1-lun],DriveState())

    def test_flush_failure_recovery_and_peer(self):
        for mapping,victim in product(((0,1),(1,0)),(0,1)):
            p=tuple(PowerPolicy(2,2) if i==victim else PowerPolicy() for i in (0,1))
            q=lab(mapping,p);peer=1-victim
            t=q.submit(1,victim,'write',lba=4,count=1,data=block(81))
            q.advance();q.take(t)
            q.media[victim].fail_next('flush','injected-flush-error')
            q.advance(2)
            self.assertEqual(q.drives[victim],DriveState('flush-failed',error='injected-flush-error'))
            self.assertTrue(q.media[victim].snapshot().dirty)
            self.assert_rejected(q,q.wake,victim)
            self.assert_rejected(q,q.submit,1,victim,'read',count=1)
            t=q.submit(2,peer,'write',lba=4,count=1,data=block(82),fua=True)
            q.advance(10)
            self.assertEqual(q.take(t).status,GOOD)
            self.assertEqual(q.drives[victim].phase,'flush-failed')
            self.assertTrue(q.retry(victim))
            self.assertEqual(q.drives[victim].phase,'standby')
            self.assertFalse(q.media[victim].snapshot().dirty)
            self.assertEqual(q.media[peer].read(4),block(82))
            q.disconnect(victim,power_loss=True);q.reconnect(victim,power_on=True)
            t=q.submit(1,victim,'read',lba=4,count=1);q.advance()
            self.assertEqual(q.take(t).data,block(81))

    def test_disconnect_pending_and_replay(self):
        for mapping,victim,loss in product(((0,1),(1,0)),(0,1),(False,True)):
            q=lab(mapping,(PowerPolicy(3,2),PowerPolicy(3,2)));peer=1-victim
            t=q.submit(1,victim,'write',lba=6,count=1,data=block(91),fua=True,latency=None,timeout=100)
            u=q.submit(2,peer,'write',lba=6,count=1,data=block(92),fua=True,latency=4)
            before=q.snapshot()
            def finish():
                q.advance(2);q.disconnect(victim,power_loss=loss)
                r=q.take(t)
                self.assertEqual((r.status,r.detail),(None,'disconnected'))
                self.assertEqual(q.drives[victim].phase,'disconnected')
                q.advance(2);self.assertEqual(q.take(u).status,GOOD)
                q.advance(3);self.assertEqual(q.drives[peer].phase,'standby')
                q.reconnect(victim,power_on=loss)
                self.assertEqual(q.media[victim].read(6),ZERO)
                self.assertEqual(q.media[peer].read(6),block(92))
                q.wake(peer);q.advance(2)
                return q.snapshot()
            end=finish();q.restore(before);self.assertEqual(finish(),end)
            for bad in (replace(end,identity=()),replace(end,drives=(DriveState('waking'),end.drives[1])),
                        replace(end,drives=(DriveState('standby',idle=1),end.drives[1])),
                        replace(end,drives=(DriveState('offline',error='bad'),end.drives[1]))):
                with self.assertRaises(ValueError):q.restore(bad)
                self.assertEqual(q.snapshot(),end)

    def test_file_lock_failure_isolated(self):
        from contextlib import ExitStack
        for mapping,victim in product(((0,1),(1,0)),(0,1)):
            with tempfile.TemporaryDirectory() as td:
                root=Path(td);peer=1-victim
                with ExitStack() as stack:
                    media=tuple(stack.enter_context(FileMedia(root/str(i),32,name=f'power-file-{i}',create=True)) for i in (0,1))
                    q=lab(mapping,tuple(PowerPolicy(2,2) if i==victim else PowerPolicy() for i in (0,1)),media)
                    for lun in (0,1):
                        t=q.submit(1,lun,'write',lba=3,count=1,data=block(0x30+lun),fua=True)
                        q.advance();q.take(t)
                    t=q.submit(1,victim,'write',lba=3,count=1,data=block(0x99))
                    q.advance();q.take(t)
                    lock=sqlite3.connect(root/str(mapping[victim])/FILENAME,isolation_level=None)
                    try:
                        lock.execute('BEGIN IMMEDIATE')
                        q.advance(2)
                        self.assertEqual(q.drives[victim],DriveState('offline',error='persistent-io-error'))
                        self.assertFalse(q.media[victim].online)
                        before=(tuple(q.drives),q.host.dma.scheduler.snapshot(),tuple(q.host._tasks.items()))
                        with self.assertRaises(QueueRejected):q.submit(1,victim,'read',count=1)
                        self.assertEqual((tuple(q.drives),q.host.dma.scheduler.snapshot(),tuple(q.host._tasks.items())),before)
                        t=q.submit(2,peer,'write',lba=4,count=1,data=block(0x88),fua=True)
                        q.advance();self.assertEqual(q.take(t).status,GOOD)
                    finally:lock.close()
                with ExitStack() as stack:
                    media=tuple(stack.enter_context(FileMedia(root/str(i),32,name=f'power-file-{i}')) for i in (0,1))
                    for lun in (0,1):self.assertEqual(media[mapping[lun]].read(3),block(0x30+lun))
                    self.assertEqual(media[mapping[peer]].read(4),block(0x88))
                    self.assertEqual(media[mapping[victim]].read(4),ZERO)


    def test_transport_reset_does_not_change_power_or_peer(self):
        for mapping,victim in product(((0,1),(1,0)),(0,1)):
            q=lab(mapping,(PowerPolicy(3,3),PowerPolicy()))
            peer=1-victim
            t=q.submit(1,victim,'write',lba=7,count=1,data=block(71),fua=True,latency=None,timeout=10)
            u=q.submit(2,peer,'write',lba=7,count=1,data=block(72),fua=True,latency=2)
            q.reset_lun(victim)
            r=q.take(t)
            self.assertEqual((r.status,r.detail),(None,'port-reset'))
            q.advance(2);self.assertEqual(q.take(u).status,GOOD)
            self.assertEqual(q.media[victim].read(7),ZERO)
            self.assertEqual(q.media[peer].read(7),block(72))
            self.assertTrue(q.stop(victim))
            q.reset_lun(victim);self.assertEqual(q.drives[victim].phase,'standby')
            q.wake(victim);q.advance(1)
            before=q.drives[victim]
            q.reset_lun(victim);self.assertEqual(q.drives[victim],before)
            q.advance(2);self.assertEqual(q.drives[victim],DriveState())
            q.disconnect(victim,power_loss=True)
            self.assert_rejected(q,q.reset_lun,victim)
