import unittest
from dataclasses import replace
from emulator.runner import CpuSession
from emulator.storage.taskfile import F7,FD,CapturedTaskfile,decode,submit
from emulator.storage.ata import Request,IDENTIFY,SMART,READ_DMA_EXT,WRITE_DMA_FUA_EXT,READ_DMA,FLUSH_EXT
from emulator.tests.test_scheduler import lab,block

def task(op,fields,route=F7):
    return CapturedTaskfile(route,bytes(fields),op,131)

class TaskfileTests(unittest.TestCase):
    def test_explicit_native_latches(self):
        for addr in (0xaa,0xba):
            code=bytes((0x74,0x55,0xf5,addr,0xe5,addr))
            with CpuSession(code) as c:
                c.step();s=c.snapshot()
                self.assertEqual(c.step()['reason'],'unmodeled-sfr')
                self.assertEqual(c.snapshot(),s)
            with CpuSession(code,taskfile_latch=addr) as c:
                c.step();s=c.snapshot();r=c.step()
                self.assertEqual(r['taskfile_write'],{'address':addr,'value':0x55})
                self.assertEqual(c.state()['sfr'][addr-128],0x55)
                final=c.snapshot();c.restore(s);self.assertEqual(c.step(),r)
                self.assertEqual(c.snapshot(),final)
                self.assertEqual(c.step()['reason'],'unmodeled-sfr')
                self.assertEqual(c.snapshot(),final)
                with CpuSession(code,taskfile_latch=0xaa if addr==0xba else 0xba) as other:
                    with self.assertRaises(ValueError):other.restore(s)
            with CpuSession(bytes((0xf5,addr)),taskfile_latch=0xaa if addr==0xba else 0xba) as c:
                self.assertEqual(c.step()['reason'],'unmodeled-sfr')
            with CpuSession(bytes((0xf5,)),taskfile_latch=addr) as c:
                s=c.snapshot();r=c.step();self.assertNotIn('taskfile_write',r)
                self.assertEqual(c.snapshot(),s)
    def test_interleaved_fields(self):
        t=task(READ_DMA_EXT,(0,0,0x34,0x12,0x66,0x33,0x55,0x22,0x44,0x11,0x40))
        self.assertEqual(decode(t),Request(READ_DMA_EXT,0x112233445566,0x1234))
        t=task(READ_DMA,(0,0,0,0,0x66,0,0x55,0,0x44,0,0xe3))
        self.assertEqual(decode(t),Request(READ_DMA,0x03445566,0))
        t=task(SMART,(0xd0,0,1,0,0,0,0x4f,0,0xc2,0,0x40))
        self.assertEqual(decode(t),Request(SMART,0xc24f00,1,0xd0))
    def test_reject_unsupported_shapes_and_payload(self):
        s,a,b=lab();before=s.snapshot()
        for t in (task(0xff,[0]*11),task(READ_DMA_EXT,[0]*11),
                  task(SMART,[0]*11),task(WRITE_DMA_FUA_EXT,[0,0,1,0,0,0,0,0,0,0,0x40])):
            with self.assertRaises(ValueError):submit(s,t,0,0)
            self.assertEqual(s.snapshot(),before)
        with self.assertRaises(ValueError):decode(task(IDENTIFY,[0]*10+[0x40]),data=b'x')
    def test_explicit_port_not_destination(self):
        s,a,b=lab()
        t=task(WRITE_DMA_FUA_EXT,[0,0,1,0,3,0,0,0,0,0,0x40],FD)
        serial=submit(s,t,0,0,data=block(8))
        s.advance()
        self.assertTrue(s.take(0,0,serial).result.ok)
        self.assertEqual(a.read(3),block(8))
        self.assertEqual(b.read(3),bytes(512))
        a.power_loss();a.power_on()
        self.assertEqual(a.read(3),block(8))
        t=task(FLUSH_EXT,[0]*10+[0x40])
        serial=submit(s,t,1,0);s.advance()
        self.assertTrue(s.take(1,0,serial).result.ok)
