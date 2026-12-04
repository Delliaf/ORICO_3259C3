"""Synthetic command-level ATA tests. No real device or SATA FIS."""
from pathlib import Path
import tempfile
import unittest
from emulator.storage.media import Media,SECTOR,ZERO
from emulator.storage.file_media import FileMedia
from emulator.storage.ata import (AtaDevice,DualPorts,Request,READ,READ_DMA,WRITE,
    READ_EXT,READ_DMA_EXT,WRITE_EXT,WRITE_DMA_EXT,WRITE_DMA_FUA_EXT,DSM,FLUSH,
    FLUSH_EXT,IDENTIFY,SET_FEATURES,SMART,ABRT,IDNF,UNC)

def block(n):
    return bytes([n])*SECTOR

def word(data,n):
    return int.from_bytes(data[2*n:2*n+2],'little')

def dsm(*ranges):
    return b''.join(a.to_bytes(6,'little')+n.to_bytes(2,'little') for a,n in ranges).ljust(SECTOR,b'\0')

class AtaTests(unittest.TestCase):
    def test_identify_cache_and_kind(self):
        for kind,rpm,trim in (('hdd',7200,False),('smr',5400,True),('ssd',1,True)):
            m=Media(1<<32,name=kind,kind=kind,trim=trim)
            d=AtaDevice(m,rpm=rpm)
            x=d.execute(Request(IDENTIFY))
            self.assertTrue(x.ok);self.assertEqual(len(x.data),512)
            self.assertEqual(sum(x.data)&255,0);self.assertEqual(x.data[510],0xa5)
            self.assertEqual(word(x.data,217),rpm)
            self.assertEqual(word(x.data,169)&1,int(trim))
            self.assertEqual(int.from_bytes(x.data[200:208],'little'),1<<32)
            self.assertTrue(word(x.data,85)&0x20)
            self.assertTrue(d.execute(Request(SET_FEATURES,feature=0x82)).ok)
            self.assertFalse(word(d.execute(Request(IDENTIFY)).data,85)&0x20)
            self.assertTrue(d.execute(Request(SET_FEATURES,feature=0x02)).ok)
    def test_read_write_and_fua(self):
        m=Media(1<<40,name='sparse');d=AtaDevice(m);high=(1<<40)-1
        self.assertTrue(d.execute(Request(WRITE_EXT,high,data=block(1))).ok)
        self.assertTrue(d.execute(Request(WRITE_DMA_FUA_EXT,high,data=block(2))).ok)
        self.assertTrue(d.execute(Request(WRITE_DMA_EXT,1,data=block(3))).ok)
        self.assertEqual(d.execute(Request(READ_DMA_EXT,high)).data,block(2))
        m.power_loss();m.power_on()
        self.assertEqual(d.execute(Request(READ_EXT,high)).data,block(2))
        self.assertEqual(d.execute(Request(READ_EXT,1)).data,ZERO)
        self.assertTrue(d.execute(Request(WRITE,2,data=block(4))).ok)
        self.assertTrue(d.execute(Request(FLUSH)).ok)
        self.assertEqual(d.execute(Request(READ_DMA,2)).data,block(4))
        self.assertEqual(d.execute(Request(READ,1<<28)).error,IDNF)
        self.assertEqual(d.execute(Request(READ,0,count=256)).error,ABRT)
        self.assertEqual(d.execute(Request(WRITE_EXT,0,count=2,data=block(3))).error,ABRT)
        self.assertEqual(d.execute(Request(READ_EXT,high,count=2)).error,IDNF)
    def test_atomic_trim_and_bounds(self):
        m=Media(8,name='trim',trim=True,base=block(1)*8);d=AtaDevice(m)
        before=m.snapshot()
        r=d.execute(Request(DSM,feature=1,data=dsm((1,2),(7,2))))
        self.assertEqual(r.error,IDNF);self.assertEqual(m.snapshot(),before)
        self.assertTrue(d.execute(Request(DSM,feature=1,data=dsm((1,2),(5,1)))).ok)
        self.assertEqual(m.read(0,8),block(1)+ZERO*2+block(1)*2+ZERO+block(1)*2)
        self.assertEqual(d.execute(Request(DSM,feature=0,data=dsm((0,1)))).error,ABRT)
        other=AtaDevice(Media(8,name='no-trim'))
        self.assertEqual(other.execute(Request(DSM,feature=1,data=dsm((0,1)))).error,ABRT)
    def test_smart_and_errors(self):
        m=Media(8,name='smart');d=AtaDevice(m)
        def smart(feature,lba=0xc24f00):return d.execute(Request(SMART,lba=lba,feature=feature))
        self.assertEqual(smart(0xd0,0).error,ABRT)
        r=smart(0xd0);self.assertTrue(r.ok);self.assertEqual(sum(r.data)&255,0)
        self.assertEqual(smart(0xda).error,ABRT) # no fabricated health verdict
        self.assertTrue(smart(0xd9).ok);self.assertEqual(smart(0xd0).error,ABRT)
        self.assertTrue(smart(0xd8).ok);self.assertTrue(smart(0xd0).ok)
        m.fail_next('read','uncorrectable')
        self.assertEqual(d.execute(Request(READ_EXT)).error,UNC)
        m.fail_next('flush','timeout')
        r=d.execute(Request(FLUSH_EXT));self.assertFalse(r.ok);self.assertIsNone(r.status)
        self.assertEqual(r.detail,'timeout')
        self.assertEqual(d.execute(Request(0xff)).error,ABRT)
    def test_port_isolation_and_persistent_commands(self):
        with tempfile.TemporaryDirectory() as root:
            a=Path(root)/'a';b=Path(root)/'b'
            with FileMedia(a,8,name='port0',create=True,trim=True) as m0,FileMedia(b,8,name='port1',create=True) as m1:
                ports=DualPorts(AtaDevice(m0,rpm=5400),AtaDevice(m1,rpm=7200))
                self.assertTrue(ports.execute(0,Request(WRITE_DMA_FUA_EXT,2,data=block(2))).ok)
                self.assertTrue(ports.execute(1,Request(WRITE_EXT,2,data=block(4))).ok)
                self.assertTrue(ports.execute(1,Request(FLUSH_EXT)).ok)
                m0.power_loss()
                self.assertIsNone(ports.execute(0,Request(IDENTIFY)).status)
                self.assertEqual(ports.execute(1,Request(READ_EXT,2)).data,block(4))
                m0.power_on();self.assertTrue(ports.execute(0,Request(DSM,feature=1,data=dsm((2,1)))).ok)
                self.assertEqual(DualPorts(AtaDevice(m0)).execute(1,Request(IDENTIFY)).detail,'no-device')
            with FileMedia(a,8,name='port0',trim=True) as m0,FileMedia(b,8,name='port1') as m1:
                self.assertEqual(m0.read(2),ZERO);self.assertEqual(m1.read(2),block(4))
    def test_bad_requests(self):
        for kw in ({'opcode':256},{'opcode':1,'count':65536},{'opcode':1,'lba':-1},{'opcode':1,'data':bytearray(1)}):
            with self.assertRaises(ValueError):Request(**kw)
        d=AtaDevice(Media(8,name='a'))
        with self.assertRaises(ValueError):DualPorts(d,d)
