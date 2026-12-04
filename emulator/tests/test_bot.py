"""Offline BOT command framing and data integrity checks."""
from dataclasses import replace
from pathlib import Path
import itertools
import subprocess
import sys
import tempfile
from unittest.mock import patch
from struct import pack,unpack
import unittest
from emulator.storage.bot import BotReference,TransportError
from emulator.storage.scsi import ScsiReference
from emulator.storage.scheduler import MAX_TICK
from emulator.tests.test_scsi import rw
from emulator.tests.test_dma_replay import fixture,block

def cbw(tag,lun,cdb,length=0,flags=0,padding=0):
    return pack('<4sIIBBB',b'USBC',tag,length,flags,lun,len(cdb))+cdb+bytes([padding])*(16-len(cdb))

def status(raw):
    return unpack('<4sIIB',raw)

def recover(b):
    b.reset();b.clear_halt('in');b.clear_halt('out')

class BotTests(unittest.TestCase):
    def test_roundtrip(self):
        for mapping,width,chunk in itertools.product(((0,1),(1,0)),(10,16),(1,127,512,1024)):
            dma,media=fixture();b=BotReference(ScsiReference(dma,mapping))
            for lun in (0,1):
                data=block(0xaa+lun)*2
                tag=0xdead0000+lun
                before=dma.snapshot()
                b.begin(cbw(tag,lun,rw(width,True,3,2,True),1024,padding=255))
                for i in range(0,len(data),chunk):
                    b.write(data[i:i+chunk])
                    if i+chunk<len(data):
                        self.assertEqual(dma.snapshot(),before)
                        with self.assertRaises(TransportError):b.finish()
                self.assertEqual(status(b.finish()),(b'USBS',tag,0,0))
                b.begin(cbw(tag,lun,rw(width,False,3,2),1024,128))
                self.assertEqual(b.phase,'in')
                with self.assertRaises(TransportError):b.finish()
                with self.assertRaises(TransportError):b.begin(cbw(1,lun,bytes(6)))
                result=b''
                while b.phase=='in':result+=b.read(chunk)
                self.assertEqual(result,data)
                self.assertEqual(status(b.finish()),(b'USBS',tag,0,0))
                media[mapping[lun]].power_loss();media[mapping[lun]].power_on()
                self.assertEqual(media[mapping[lun]].read(3,2),data)

    def test_residual_and_command_failure(self):
        dma,media=fixture();b=BotReference(ScsiReference(dma))
        b.begin(cbw(0xffffffff,0,bytes((0x12,0,0,0,64,0)),64,128))
        self.assertEqual(len(b.read(64)),36)
        self.assertEqual(status(b.finish()),(b'USBS',0xffffffff,28,0))
        media[0].fail_next('read','uncorrectable')
        b.begin(cbw(7,0,rw(10,False,0),512,128))
        self.assertEqual(status(b.finish()),(b'USBS',7,512,1))
        b.begin(cbw(8,0,bytes((3,0,0,0,18,0)),18,128))
        d=b.read(18);self.assertEqual((d[2],d[12],d[13]),(3,0x11,0))
        self.assertEqual(status(b.finish()),(b'USBS',8,0,0))
        b.begin(cbw(9,1,bytes(6),flags=128))
        self.assertEqual(status(b.finish()),(b'USBS',9,0,0))

    def test_invalid_framing_and_phase(self):
        dma,_=fixture();b=BotReference(ScsiReference(dma));before=dma.snapshot()
        good=cbw(1,0,rw(10,True,0),512)
        for raw in (good[:-1],good+b'x',b'BAD!'+good[4:],
                    good[:12]+b'\x01'+good[13:],good[:13]+b'\x02'+good[14:],
                    good[:14]+b'\x00'+good[15:],good[:14]+b'\x11'+good[15:],
                    good[:8]+pack('<I',0xffffffff)+good[12:]):
            with self.assertRaises(TransportError):b.begin(raw)
            self.assertEqual(b.phase,'recovery')
            with self.assertRaises(TransportError):b.begin(good)
            with self.assertRaises(TransportError):b.finish()
            b.reset()
            with self.assertRaises(TransportError):b.clear_halt('out')
            b.clear_halt('in');b.clear_halt('out')
            self.assertEqual(dma.snapshot(),before)
        for raw in (cbw(2,0,rw(10,True,0),512,128),
                    cbw(3,0,rw(10,True,0),0),
                    cbw(4,0,rw(10,False,0),256,128)):
            b.begin(raw)
            self.assertEqual(status(b.finish()),(b'USBS',int.from_bytes(raw[4:8],'little'),int.from_bytes(raw[8:12],'little'),2))
            self.assertEqual(b.phase,'recovery')
            recover(b);self.assertEqual(dma.snapshot(),before)

    def test_reset_and_transport_failure(self):
        for cut in (0,1,511,512):
            dma,media=fixture();b=BotReference(ScsiReference(dma))
            before=dma.snapshot()
            b.begin(cbw(1,0,rw(10,True,3,1,True),512))
            if cut:b.write(block(0x66)[:cut])
            recover(b)
            if cut<512:self.assertEqual(dma.snapshot(),before)
            else:self.assertEqual(media[0].read(3),block(0x66))
            b.begin(cbw(1,0,rw(10,False,3),512,128))
            self.assertEqual(b.read(512),block(0x66 if cut==512 else 0))
            self.assertEqual(status(b.finish()),(b'USBS',1,0,0))
        dma,media=fixture();b=BotReference(ScsiReference(dma));before=media[0].snapshot()
        initial=dma.snapshot()
        b.begin(cbw(2,0,rw(10,True,3),512))
        b.write(b'x'*511)
        with self.assertRaises(TransportError):b.write(b'xx')
        self.assertEqual(dma.snapshot(),initial)
        recover(b)
        b.begin(cbw(3,0,rw(10,True,3),512),latency=None,timeout=3)
        with self.assertRaises(TransportError):b.write(block(0x77))
        self.assertEqual(b.phase,'recovery')
        self.assertEqual(media[0].snapshot(),before)
        with self.assertRaises(TransportError):b.finish()
        recover(b)
        b.begin(cbw(4,1,rw(10,False,0),512,128))
        self.assertEqual(b.read(512),block(0x11))
        self.assertEqual(status(b.finish()),(b'USBS',4,0,0))


    def test_snapshot_at_out_in_status_and_recovery(self):
        for mapping in ((0,1),(1,0)):
            dma,_=fixture();b=BotReference(ScsiReference(dma,mapping))
            data=block(0x71)*2
            b.begin(cbw(4,0,rw(10,True,3,2,True),1024))
            b.write(data[:127]);start=b.snapshot()

            def finish():
                b.write(data[127:])
                w=b.finish()
                b.begin(cbw(5,0,rw(16,False,3,2),1024,128))
                self.assertEqual(b.read(129),data[:129])
                middle=b.snapshot()
                rest=b.read(1024)
                status=b.finish()
                end=b.snapshot()
                b.restore(middle)
                self.assertEqual((b.read(1024),b.finish(),b.snapshot()),(rest,status,end))
                self.assertEqual(rest,data[129:])
                return w,status,end

            end=finish();b.restore(start);self.assertEqual(finish(),end)
            before=b.snapshot()
            for bad in (replace(start,payload=data),
                        replace(start,command=replace(start.command,tag=True)),
                        replace(start,command=replace(start.command,direction='in')),
                        replace(start,status=b'x'),
                        replace(start,timing=(0,100)),
                        replace(start,scsi=replace(start.scsi,dma=replace(start.scsi.dma,scheduler=replace(start.scsi.dma.scheduler,tick=MAX_TICK)))),
                        replace(before,phase='in'),
                        replace(before,detail='bad'),
                        replace(start,scsi=replace(start.scsi,lun_to_port=tuple(reversed(mapping))))):
                with self.assertRaises(ValueError):b.restore(bad)
                self.assertEqual(b.snapshot(),before)
            b.begin(cbw(6,0,rw(10,False,3),512,128))
            b.read(512);pending=b.snapshot();packet=b.finish()
            b.restore(pending);self.assertEqual(b.finish(),packet)
            b.begin(cbw(7,0,rw(10,False,3),256,128))
            pending=b.snapshot()
            self.assertEqual(status(b.finish())[-1],2)
            recovering=b.snapshot();recover(b)
            b.restore(pending);self.assertEqual(status(b.finish())[-1],2)
            self.assertEqual(b.snapshot(),recovering)
            b.reset();b.clear_halt('in');half=b.snapshot()
            b.clear_halt('out');idle=b.snapshot()
            b.restore(half);b.clear_halt('out');self.assertEqual(b.snapshot(),idle)

    def test_backend_error_not_phase_error(self):
        dma,_=fixture();b=BotReference(ScsiReference(dma))
        before=b.snapshot()
        with self.assertRaises(ValueError):b.begin(cbw(1,0,bytes(6)),timeout=0)
        self.assertEqual(b.snapshot(),before)
        with patch.object(b.scsi,'execute',side_effect=ValueError('backend failure')):
            with self.assertRaisesRegex(ValueError,'backend failure'):b.begin(cbw(1,0,bytes(6)))
        self.assertEqual(b.phase,'recovery')
        with self.assertRaises(TransportError):b.finish()
        recover(b);self.assertEqual(b.snapshot(),before)

    def test_file_backed_abrupt_process_exit(self):
        # Entire child workload uses temporary virtual SQLite media, not devices.
        child='''import os,sys
from pathlib import Path
from emulator.storage.file_media import FileMedia
from emulator.storage.ata import AtaDevice,DualPorts
from emulator.storage.scheduler import Scheduler
from emulator.storage.dma import DmaAdapter
from emulator.storage.scsi import ScsiReference
from emulator.storage.bot import BotReference
from emulator.tests.test_bot import cbw,status,recover
from emulator.tests.test_scsi import rw
root=Path(sys.argv[1])
media=[FileMedia(root/str(p),8,name=str(p),create=True) for p in (0,1)]
b=BotReference(ScsiReference(DmaAdapter(Scheduler(DualPorts(*(AtaDevice(m) for m in media))),memory_size=4096)))
def w(p,lba,v,fua):
    b.begin(cbw(lba,p,rw(10,True,lba,1,fua),512))
    b.write(bytes([v])*512)
    assert status(b.finish())[-1]==0
for p in (0,1):
    w(p,0,0x10+p,True)
    w(p,1,0x20+p,False)
    b.begin(cbw(99,p,bytes((0x35,))+bytes(9)))
    assert status(b.finish())[-1]==0
    w(p,2,0x30+p,False)
b.begin(cbw(100,0,rw(10,True,3,1,True),512))
b.write(b'x'*511)
os._exit(0)
'''
        from emulator.storage.file_media import FileMedia
        from emulator.storage.ata import AtaDevice,DualPorts
        from emulator.storage.scheduler import Scheduler
        from emulator.storage.dma import DmaAdapter
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run([sys.executable,'-B','-c',child,tmp],check=True,timeout=20)
            with FileMedia(Path(tmp)/'0',8,name='0') as a, FileMedia(Path(tmp)/'1',8,name='1') as d:
                b=BotReference(ScsiReference(DmaAdapter(Scheduler(DualPorts(AtaDevice(a),AtaDevice(d))),memory_size=4096)))
                for p in (0,1):
                    b.begin(cbw(9,p,rw(16,False,0,4),2048,128))
                    self.assertEqual(b.read(2048),block(0x10+p)+block(0x20+p)+bytes(1024))
                    self.assertEqual(status(b.finish()),(b'USBS',9,0,0))
                with self.assertRaises(ValueError):b.snapshot()
