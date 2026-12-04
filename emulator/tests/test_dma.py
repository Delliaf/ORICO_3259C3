import unittest
from emulator.storage.ata import Request,IDENTIFY,READ_DMA_EXT,WRITE_DMA_EXT,FLUSH_EXT,UNC
from emulator.storage.scheduler import QueueRejected,READ_FPDMA,WRITE_FPDMA
from emulator.storage.dma import DmaAdapter,Span
from emulator.tests.test_scheduler import lab,block
from emulator.storage.media import ZERO

class DmaTests(unittest.TestCase):
    def test_scatter_gather_order_and_durability(self):
        s,a,b=lab();d=DmaAdapter(s,memory_size=4096)
        d.write_memory(1024,b'A'*256);d.write_memory(0,b'B'*256)
        t=d.submit(0,0,Request(WRITE_FPDMA,3), (Span(1024,256),Span(0,256)),fua=True)
        with self.assertRaises(QueueRejected):d.write_memory(1024,b'X')
        d.advance()
        self.assertTrue(d.take(0,0,t).result.ok)
        a.power_loss();a.power_on()
        self.assertEqual(a.read(3),b'A'*256+b'B'*256)
        d.write_memory(2000,b'Z'*512)
        r=d.submit(0,1,Request(READ_FPDMA,3),(Span(3000,128),Span(2000,384)))
        d.advance()
        self.assertEqual(d.read_memory(2000,384),b'Z'*384)
        c=d.take(0,1,r)
        self.assertTrue(c.result.ok);self.assertEqual(c.result.data,b'')
        self.assertEqual(d.read_memory(3000,128),b'A'*128)
        self.assertEqual(d.read_memory(2000,384),b'A'*128+b'B'*256)
        self.assertEqual(b.read(3),ZERO)

    def test_invalid_descriptors_no_submission(self):
        s,_,_=lab();d=DmaAdapter(s,memory_size=1024)
        before=s.snapshot()
        for spans in ((Span(0,511),),(Span(800,512),),()):
            with self.assertRaises(ValueError):d.submit(0,0,Request(READ_DMA_EXT),spans)
            self.assertEqual(s.snapshot(),before)
        with self.assertRaises(QueueRejected):d.submit(0,0,Request(READ_DMA_EXT),(Span(0,256),Span(128,256)))
        with self.assertRaises(ValueError):d.submit(0,0,Request(WRITE_DMA_EXT,data=block(1)),(Span(0,512),))
        self.assertEqual(s.snapshot(),before)
        self.assertEqual(d.read_memory(0,1024),bytes(1024))

    def test_cross_port_reservation_and_failed_read(self):
        s,a,b=lab();d=DmaAdapter(s,memory_size=2048)
        d.write_memory(0,block(7));b.write(0,block(9),fua=True)
        a.fail_next('read','uncorrectable')
        t=d.submit(0,0,Request(READ_DMA_EXT),(Span(0,512),))
        with self.assertRaises(QueueRejected):d.submit(1,0,Request(READ_DMA_EXT),(Span(256,512),))
        u=d.submit(1,0,Request(READ_DMA_EXT),(Span(512,512),))
        d.advance()
        self.assertEqual(d.take(0,0,t).result.error,UNC)
        self.assertEqual(d.read_memory(0,512),block(7))
        self.assertTrue(d.take(1,0,u).result.ok)
        self.assertEqual(d.read_memory(512,512),block(9))
        d.write_memory(0,block(6))

    def test_abort_timeout_reset_does_not_scatter_or_write(self):
        s,a,b=lab();d=DmaAdapter(s,memory_size=2048)
        d.write_memory(0,block(3));d.write_memory(512,block(4))
        t=d.submit(0,0,Request(WRITE_DMA_EXT),(Span(0,512),),latency=None,timeout=3)
        u=d.submit(1,0,Request(READ_DMA_EXT),(Span(512,512),),latency=10)
        d.reset_port(1);d.advance(100)
        self.assertEqual(d.take(0,0,t).result.detail,'timeout')
        self.assertEqual(d.take(1,0,u).result.detail,'port-reset')
        self.assertEqual(a.read(0),ZERO);self.assertEqual(b.read(0),ZERO)
        self.assertEqual(d.read_memory(512,512),block(4))
        d.write_memory(0,block(5))
        v=d.submit(0,0,Request(WRITE_DMA_EXT),(Span(0,512),),latency=10)
        d.abort(0,0,v);d.advance(20)
        self.assertEqual(d.take(0,0,v).result.detail,'aborted')
        self.assertEqual(a.read(0),ZERO)

    def test_identify_and_non_data(self):
        s,_,_=lab();d=DmaAdapter(s,memory_size=1024)
        t=d.submit(0,0,Request(IDENTIFY),(Span(0,512),))
        u=d.submit(0,1,Request(FLUSH_EXT))
        d.advance()
        self.assertTrue(d.take(0,0,t).result.ok)
        self.assertTrue(d.take(0,1,u).result.ok)
        self.assertEqual(d.read_memory(510,1),b'\xa5')
        self.assertEqual(sum(d.read_memory(0,512))&255,0)
