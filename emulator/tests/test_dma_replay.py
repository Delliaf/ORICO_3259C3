"""Source-only composition of dual-port DMA, queues and virtual media replay."""
from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from emulator.storage.ata import AtaDevice,DualPorts,Request,FLUSH_EXT,READ_DMA_EXT
from emulator.storage.dma import DmaAdapter,Span
from emulator.storage.file_media import FileMedia
from emulator.storage.scheduler import Scheduler,QueueRejected,READ_FPDMA,WRITE_FPDMA
from emulator.storage.media import Media,ZERO


def block(n):
    return bytes([n])*512


def fixture():
    media=tuple(Media(16,name=f'disk{i}',kind='hdd') for i in range(2))
    for i,m in enumerate(media):
        m.write(0,block(0x10+i),fua=True)
        m.write(1,block(0x20+i))
    d=DmaAdapter(Scheduler(DualPorts(*(AtaDevice(m,rpm=5400) for m in media))),memory_size=4096)
    return d,media


class DmaReplayTests(unittest.TestCase):
    def test_dual_port_disconnect_replay(self):
        for victim in (0,1):
            for power_loss in (False,True):
                for delay in (1,2,4,8):
                    with self.subTest(victim=victim,power_loss=power_loss,delay=delay):
                        d,media=fixture();good=1-victim
                        d.write_memory(0,block(0xa0))
                        d.write_memory(512,block(0xb0))
                        d.write_memory(1024,block(0xc0))
                        d.write_memory(1536,block(0xd0))
                        lost=d.submit(victim,0,Request(READ_FPDMA), (Span(0,512),),latency=10)
                        lost_write=d.submit(victim,1,Request(WRITE_FPDMA,2),(Span(512,512),),latency=11,fua=True)
                        read=d.submit(good,0,Request(READ_FPDMA),(Span(1024,128),Span(1152,384)),latency=1)
                        write=d.submit(good,1,Request(WRITE_FPDMA,2),(Span(1536,512),),latency=delay+3,fua=True)
                        flush=d.submit(good,2,Request(FLUSH_EXT),latency=1)
                        d.advance(2)
                        start=d.snapshot()
                        self.assertEqual(len(start.scheduler.pending),4)
                        self.assertEqual(len(start.scheduler.completed),1)

                        def finish(partition):
                            for addr in (0,512,1024,1536):
                                with self.assertRaises(QueueRejected):d.write_memory(addr,b'x')
                            d.disconnect(victim,power_loss=power_loss)
                            self.assertEqual(d.take(victim,0,lost).result.detail,'disconnected')
                            self.assertEqual(d.take(victim,1,lost_write).result.detail,'disconnected')
                            self.assertEqual(d.read_memory(0,512),block(0xa0))
                            self.assertEqual(d.read_memory(512,512),block(0xb0))
                            # Healthy already completed read remains reserved and must scatter once.
                            self.assertEqual(d.read_memory(1024,512),block(0xc0))
                            self.assertTrue(d.take(good,0,read).result.ok)
                            self.assertEqual(d.read_memory(1024,512),block(0x10+good))
                            with self.assertRaises(QueueRejected):d.take(good,0,read)
                            if partition:
                                for _ in range(12):d.advance()
                            else:d.advance(12)
                            self.assertTrue(d.take(good,1,write).result.ok)
                            self.assertTrue(d.take(good,2,flush).result.ok)
                            d.reconnect(victim,power_on=power_loss)
                            self.assertEqual(media[victim].read(0,3),block(0x10+victim)+(ZERO if power_loss else block(0x20+victim))+ZERO)
                            self.assertEqual(media[good].read(0,3),block(0x10+good)+block(0x20+good)+block(0xd0))
                            # Actual tag reuse must not accept earlier completion serial.
                            later=d.submit(victim,0,Request(READ_DMA_EXT),(Span(0,512),))
                            self.assertGreater(later,lost)
                            d.advance()
                            before=d.snapshot()
                            with self.assertRaises(QueueRejected):d.take(victim,0,lost)
                            self.assertEqual(d.snapshot(),before)
                            self.assertTrue(d.take(victim,0,later).result.ok)
                            self.assertEqual(d.read_memory(0,512),block(0x10+victim))
                            media[good].power_loss();media[good].power_on()
                            self.assertEqual(media[good].read(1,2),block(0x20+good)+block(0xd0))
                            return d.snapshot()

                        end=finish(False)
                        d.restore(start);self.assertEqual(d.snapshot(),start)
                        self.assertEqual(finish(True),end)
                        d.restore(end);self.assertEqual(d.snapshot(),end)

    def test_malformed_composite_snapshots_atomic(self):
        d,_=fixture()
        d.write_memory(512,block(0x33))
        d.submit(0,0,Request(READ_FPDMA),(Span(0,512),),latency=1)
        d.submit(1,0,Request(WRITE_FPDMA,3),(Span(512,512),),latency=5)
        d.submit(1,1,Request(FLUSH_EXT),latency=1)
        d.advance()
        s=d.snapshot()
        a,b,c=s.transfers
        mutations=[
            replace(s,memory=s.memory[:-1]),
            replace(s,memory=bytearray(s.memory)),
            replace(s,memory=s.memory[:512]+block(0x34)+s.memory[1024:]),
            replace(s,transfers=s.transfers[:-1]),
            replace(s,transfers=(a,a,b,c)),
            replace(s,transfers=(replace(a,serial=a.serial+1),b,c)),
            replace(s,transfers=(replace(a,port=True),b,c)),
            replace(s,transfers=(replace(a,inbound=False),b,c)),
            replace(s,transfers=(replace(a,spans=()),b,c)),
            replace(s,transfers=(replace(a,spans=(Span(0,511),)),b,c)),
            replace(s,transfers=(replace(a,spans=(Span(4000,512),)),b,c)),
            replace(s,transfers=(replace(a,spans=(Span(512,512),)),b,c)),
            replace(s,transfers=(a,replace(b,request=replace(b.request,lba=4)),c)),
            replace(s,transfers=(a,b,replace(c,inbound=True))),
            replace(s,scheduler=replace(s.scheduler,connected=(True,1))),
            replace(s,scheduler=replace(s.scheduler,identity=())),
            replace(s,scheduler=replace(s.scheduler,completed=(replace(s.scheduler.completed[0],result=replace(s.scheduler.completed[0].result,data=b'')),))),
            replace(s,scheduler=replace(s.scheduler,devices=(s.scheduler.devices[0],(replace(s.scheduler.devices[1][0],identity='bad'),s.scheduler.devices[1][1])))),
        ]
        for n,bad in enumerate(mutations):
            with self.subTest(mutation=n):
                with self.assertRaises(ValueError):d.restore(bad)
                self.assertEqual(d.snapshot(),s)

    def test_persistent_media_snapshot_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            with FileMedia(Path(tmp)/'disk',8,name='persist',create=True) as a:
                d=DmaAdapter(Scheduler(DualPorts(AtaDevice(a))),memory_size=4096)
                a.write(0,block(7),fua=True)
                before=d.scheduler.snapshot()
                with self.assertRaises(ValueError):d.snapshot()
                with self.assertRaises(ValueError):d.restore(fixture()[0].snapshot())
                self.assertEqual(d.scheduler.snapshot(),before)
            with FileMedia(Path(tmp)/'disk',8,name='persist') as a:
                self.assertEqual(a.read(0),block(7))

    def test_unowned_scheduler_entry_rejected(self):
        d,_=fixture()
        serial=d.scheduler.submit(0,0,Request(FLUSH_EXT))
        d.advance()
        before=d.scheduler.snapshot()
        with self.assertRaises(ValueError):d.snapshot()
        with self.assertRaises(QueueRejected):d.take(0,0,serial)
        self.assertEqual(d.scheduler.snapshot(),before)
