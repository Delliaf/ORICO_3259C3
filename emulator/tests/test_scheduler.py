from dataclasses import replace
import random
import unittest
from emulator.storage.ata import AtaDevice,DualPorts,Request,READ_EXT,WRITE_EXT,FLUSH_EXT,IDENTIFY,UNC
from emulator.storage.media import Media,ZERO
from emulator.storage.scheduler import Scheduler,QueueRejected,READ_FPDMA,WRITE_FPDMA

def block(x):return bytes([x])*512
def lab(depth=32):
    a=Media(1<<24,name='port0',kind='smr',trim=True)
    b=Media(1<<24,name='port1',kind='ssd',trim=True)
    return Scheduler(DualPorts(AtaDevice(a,rpm=5400),AtaDevice(b)),depth=depth),a,b

class SchedulerTests(unittest.TestCase):
    def rejected(self,reason,fn,*args,**kwargs):
        with self.assertRaises(QueueRejected) as cm:fn(*args,**kwargs)
        self.assertEqual(cm.exception.reason,reason)

    def test_parallel_reordering_and_barrier(self):
        s,a,b=lab()
        s.submit(0,0,Request(WRITE_FPDMA,0,data=block(1)),latency=10)
        s.submit(0,1,Request(WRITE_FPDMA,1,data=block(2)),latency=2)
        s.submit(0,2,Request(FLUSH_EXT),latency=1)
        s.submit(0,3,Request(WRITE_FPDMA,2,data=block(3)),latency=1)
        s.submit(1,0,Request(WRITE_FPDMA,0,data=block(4)),latency=1,fua=True)
        s.advance(2)
        self.assertEqual([(c.port,c.tag,c.tick) for c in s.completions()],[(1,0,1),(0,1,2)])
        self.assertEqual(a.read(0,3),ZERO+block(2)+ZERO)
        self.assertEqual(b.read(0),block(4))
        s.advance(8)
        self.assertEqual([(c.port,c.tag,c.tick) for c in s.completions()][2:],[(0,0,10),(0,2,10),(0,3,10)])
        self.assertTrue(all(c.result.ok for c in s.completions()))
        a.power_loss();a.power_on()
        self.assertEqual(a.read(0,3),block(1)+block(2)+ZERO)

    def test_overlap_serialization(self):
        s,a,_=lab()
        s.submit(0,0,Request(WRITE_FPDMA,0,count=2,data=block(1)*2),latency=5)
        s.submit(0,1,Request(READ_FPDMA,1),latency=1)
        s.submit(0,2,Request(WRITE_FPDMA,1,data=block(2)),latency=1)
        s.advance(5)
        self.assertEqual([c.tick for c in s.completions()],[5]*3)
        self.assertEqual(s.completions()[1].result.data,block(1))
        self.assertEqual(a.read(0,2),block(1)+block(2))

    def test_depth_and_tag_reuse(self):
        s,_,_=lab(2)
        t=s.submit(0,3,Request(IDENTIFY))
        s.submit(0,4,Request(IDENTIFY))
        self.rejected('tag-in-use',s.submit,0,3,Request(IDENTIFY))
        self.rejected('queue-full',s.submit,0,5,Request(IDENTIFY))
        s.submit(1,3,Request(IDENTIFY))
        s.advance()
        self.rejected('queue-full',s.submit,0,5,Request(IDENTIFY))
        self.rejected('completion-not-found',s.take,0,3,t+1)
        self.assertTrue(s.take(0,3,t).result.ok)
        newer=s.submit(0,3,Request(IDENTIFY))
        self.assertGreater(newer,t)
        self.rejected('pending-not-found',s.abort,0,3,t)
        s.advance()
        self.assertTrue(s.take(0,3,newer).result.ok)

    def test_hang_timeout_tie_and_unblock(self):
        s,a,_=lab()
        s.submit(0,0,Request(WRITE_FPDMA,0,data=block(1)),latency=None,timeout=5)
        s.submit(0,1,Request(WRITE_FPDMA,1,data=block(2)),latency=5,timeout=5)
        s.submit(0,2,Request(FLUSH_EXT),latency=1,timeout=10)
        s.advance(1000)
        self.assertEqual([(c.tag,c.tick,c.result.detail) for c in s.completions()],[(0,5,'timeout'),(1,5,'timeout'),(2,5,'')])
        self.assertEqual(a.read(0,2),ZERO*2)
        s,a,_=lab()
        t=s.submit(0,0,Request(WRITE_FPDMA,0,data=block(1)),latency=None)
        s.submit(0,1,Request(FLUSH_EXT),latency=1)
        s.advance(3);s.abort(0,0,t)
        s.advance(20)
        self.assertEqual(s.completions()[1].tick,4)

    def test_suspend_resume_deadlines(self):
        s,a,b=lab()
        s.submit(0,0,Request(WRITE_FPDMA,0,data=block(1)),latency=1,timeout=4)
        s.submit(0,1,Request(WRITE_FPDMA,1,data=block(2)),latency=2,timeout=10)
        s.submit(1,0,Request(WRITE_FPDMA,0,data=block(3)),latency=2)
        s.suspend(0)
        self.rejected('suspended',s.submit,0,2,Request(IDENTIFY))
        s.advance(5)
        self.assertEqual([(c.port,c.tag,c.tick) for c in s.completions()],[(1,0,2),(0,0,4)])
        self.assertEqual(a.read(0,2),ZERO*2)
        s.resume(0);s.advance(3)
        self.assertEqual(s.completions()[-1].tick,6)
        self.assertEqual(a.read(1),block(2))
        self.assertEqual(b.read(0),block(3))

    def test_reset_disconnect_and_no_late_completion(self):
        s,a,b=lab()
        a.write(0,block(7));b.write(0,block(8),fua=True)
        s.submit(0,0,Request(WRITE_FPDMA,1,data=block(1)),latency=10)
        s.submit(1,0,Request(READ_FPDMA,0),latency=10)
        s.reset_port(0)
        self.assertEqual(s.completions()[0].result.detail,'port-reset')
        s.advance(10)
        self.assertEqual(s.completions()[1].result.data,block(8))
        self.assertEqual(a.read(0,2),block(7)+ZERO)
        s.submit(0,1,Request(FLUSH_EXT),latency=10)
        s.disconnect(0,power_loss=True)
        self.rejected('offline',s.submit,0,2,Request(IDENTIFY))
        s.reconnect(0,power_on=True);s.advance(100)
        self.assertEqual(a.read(0),ZERO)
        self.assertEqual(b.read(0),block(8))
        self.assertEqual(s.completions()[-1].result.detail,'disconnected')
        s.submit(0,2,Request(IDENTIFY))
        s.submit(1,2,Request(IDENTIFY))
        s.reset_all()
        self.assertTrue(all(not c.result.ok for c in s.completions() if c.tag==2))

    def test_error_and_snapshot_replay(self):
        s,a,b=lab()
        a.fail_next('read','uncorrectable')
        s.submit(0,0,Request(READ_FPDMA),latency=2)
        s.submit(1,0,Request(WRITE_FPDMA,0,data=block(9)),latency=3,fua=True)
        original=s.snapshot()
        s.advance(5);final=s.snapshot()
        self.assertEqual(s.completions()[0].result.error,UNC)
        self.assertEqual(b.read(0),block(9))
        s.restore(original);s.advance(5)
        self.assertEqual(s.snapshot(),final)
        before=s.snapshot()
        with self.assertRaises(ValueError):s.restore(replace(original,pending=original.pending+original.pending))
        self.assertEqual(s.snapshot(),before)
        with self.assertRaises(ValueError):s.restore(replace(original,identity=()))
        self.assertEqual(s.snapshot(),before)

    def test_step_partition_invariance(self):
        rng=random.Random(565)
        s,_,_=lab()
        for port in (0,1):
            for tag in range(32):
                lba=rng.randrange(16)
                s.submit(port,tag,Request(WRITE_FPDMA,lba,data=block(tag+1)),latency=rng.randrange(1,20),timeout=rng.randrange(1,30),fua=bool(tag%2))
        start=s.snapshot()
        s.advance(50);expected=s.snapshot()
        s.restore(start)
        for _ in range(50):s.advance()
        self.assertEqual(s.snapshot(),expected)
        self.assertEqual(len(s.completions()),64)

    def test_incident_isolation_and_explicit_global_reset(self):
        # PR11 observed LUN1 READ(16), 0x606608/8 blocks, then timeout
        # and LUN0 abort. This is a relative synthetic command-level analogue,
        # not proof of actual LUN mapping, timing or firmware causation.
        s,a,b=lab()
        a.write(0,block(7),fua=True)
        s.submit(1,0,Request(READ_FPDMA,0x606608,count=8),latency=None,timeout=15)
        s.submit(0,0,Request(WRITE_FPDMA,1,data=block(8)),latency=16,fua=True)
        start=s.snapshot()
        s.advance(16)
        self.assertEqual([(c.port,c.tick,c.result.detail) for c in s.completions()],[(1,15,'timeout'),(0,16,'')])
        self.assertEqual(a.read(0,2),block(7)+block(8))
        s.restore(start);s.advance(15);s.reset_all();s.advance(1)
        self.assertEqual([(c.port,c.tick,c.result.detail) for c in s.completions()],[(1,15,'timeout'),(0,15,'global-reset')])
        self.assertEqual(a.read(0,2),block(7)+ZERO)

    def test_persistent_barrier_and_port_failure(self):
        from pathlib import Path
        import tempfile
        from emulator.storage.file_media import FileMedia
        with tempfile.TemporaryDirectory() as tmp:
            p0,p1=Path(tmp)/'p0',Path(tmp)/'p1'
            with FileMedia(p0,8,name='port0',create=True) as a,FileMedia(p1,8,name='port1',create=True) as b:
                s=Scheduler(DualPorts(AtaDevice(a),AtaDevice(b)))
                s.submit(0,0,Request(WRITE_FPDMA,0,data=block(1)),latency=5)
                s.submit(0,1,Request(FLUSH_EXT),latency=1)
                s.submit(0,2,Request(WRITE_FPDMA,1,data=block(2)),latency=1)
                s.submit(1,0,Request(WRITE_FPDMA,0,data=block(3)),latency=2,fua=True)
                b.fail_next('write','uncorrectable')
                s.advance(5)
                self.assertEqual(s.completions()[0].result.error,UNC)
                self.assertTrue(all(c.result.ok for c in s.completions()[1:]))
                with self.assertRaises(ValueError):s.restore(s.snapshot())
            with FileMedia(p0,8,name='port0') as a,FileMedia(p1,8,name='port1') as b:
                self.assertEqual(a.read(0,2),block(1)+ZERO)
                self.assertEqual(b.read(0),ZERO)
