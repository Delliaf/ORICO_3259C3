"""Bounded SCSI reference validation with synthetic virtual media only."""
from dataclasses import replace
import itertools
import unittest
from emulator.storage.scsi import (ScsiReference,GOOD,CHECK,MEDIUM_READ,LBA_RANGE,
    ILLEGAL_FIELD,ILLEGAL_OPCODE,NO_SENSE)
from emulator.storage.ata import AtaDevice,DualPorts
from emulator.storage.dma import DmaAdapter
from emulator.storage.scheduler import Scheduler,MAX_TICK
from emulator.storage.media import Media
from emulator.tests.test_dma_replay import fixture,block


def rw(width,write,lba,count=1,fua=False):
    if width==10:
        return bytes((0x2a if write else 0x28,8 if fua else 0))+lba.to_bytes(4,'big')+bytes(1)+count.to_bytes(2,'big')+bytes(1)
    return bytes((0x8a if write else 0x88,8 if fua else 0))+lba.to_bytes(8,'big')+count.to_bytes(4,'big')+bytes(2)


def sense(s,lun):
    return s.execute(lun,bytes((3,0,0,0,18,0)),direction='in',length=18).data


class ScsiReferenceTests(unittest.TestCase):
    def test_read_write_flush_two_luns(self):
        for mapping,width,fua,blocks in itertools.product(((0,1),(1,0)),(10,16),(False,True),(1,2,4)):
            with self.subTest(mapping=mapping,width=width,fua=fua,blocks=blocks):
                dma,media=fixture();s=ScsiReference(dma,mapping)
                for lun in (0,1):
                    p=mapping[lun];payload=block(0xa0+lun)*blocks
                    w=s.execute(lun,rw(width,True,3,blocks,fua),direction='out',length=len(payload),data=payload)
                    self.assertEqual((w.status,w.residual,w.data),(GOOD,0,b''))
                    r=s.execute(lun,rw(width,False,3,blocks),direction='in',length=len(payload))
                    self.assertEqual((r.status,r.residual,r.data),(GOOD,0,payload))
                    self.assertEqual(r.serial,w.serial+1)
                    self.assertEqual(media[p].read(3,blocks),payload)
                    if not fua:
                        self.assertEqual(s.execute(lun,bytes(1)+bytes(5)).status,GOOD)
                        op=0x35 if width==10 else 0x91
                        self.assertEqual(s.execute(lun,bytes((op,))+bytes(width-1)).status,GOOD)
                    media[p].power_loss();media[p].power_on()
                    self.assertEqual(media[p].read(3,blocks),payload)
                self.assertEqual(media[mapping[0]].read(3,blocks),block(0xa0)*blocks)
                self.assertEqual(media[mapping[1]].read(3,blocks),block(0xa1)*blocks)

    def test_sense_isolated_and_transport_errors(self):
        for mapping,failed,width in itertools.product(((0,1),(1,0)),(0,1),(10,16)):
            dma,media=fixture();s=ScsiReference(dma,mapping);p=mapping[failed];other=1-failed
            dma.write_memory(0,block(0x5a));media[p].fail_next('read','uncorrectable')
            r=s.execute(failed,rw(width,False,0),direction='in',length=512)
            self.assertEqual((r.status,r.sense,r.residual,r.data),(CHECK,MEDIUM_READ,512,b''))
            self.assertEqual(dma.read_memory(0,512),block(0x5a))
            self.assertEqual(sense(s,other)[2],0)
            z=sense(s,failed);self.assertEqual((z[2],z[12],z[13]),MEDIUM_READ)
            self.assertEqual(sense(s,failed)[2],0)
            r=s.execute(failed,rw(width,False,16),direction='in',length=512)
            self.assertEqual((r.status,r.sense),(CHECK,LBA_RANGE))
            self.assertEqual(sense(s,failed)[12],0x21)
            for lat in (None,3,4):
                before=media[p].snapshot()
                r=s.execute(failed,rw(width,True,3),direction='out',length=512,data=block(0xcc),latency=lat,timeout=3)
                self.assertEqual((r.status,r.residual,r.sense,r.detail),(None,512,None,'timeout'))
                self.assertEqual(media[p].snapshot(),before)
                self.assertEqual(s.sense[failed],NO_SENSE)
            dma.disconnect(p)
            r=s.execute(failed,rw(width,False,0),direction='in',length=512)
            self.assertEqual((r.status,r.serial,r.detail),(None,None,'offline'))
            self.assertEqual(s.execute(other,rw(width,False,0),direction='in',length=512).data,block(0x10+mapping[other]))

    def test_inquiry_sense_capacity_and_zero_count(self):
        dma,_=fixture();s=ScsiReference(dma)
        for allocation in (0,1,18,35,36,64,255):
            r=s.execute(0,bytes((0x12,0,0,0,allocation,0)),direction='in' if allocation else 'none',length=allocation)
            self.assertEqual((len(r.data),r.residual),(min(36,allocation),max(0,allocation-36)))
        r=s.execute(0,bytes((0x25,))+bytes(9),direction='in',length=8)
        self.assertEqual(r.data,bytes.fromhex('0000000f00000200'))
        for n in (0,8,12,32,64):
            c=bytes((0x9e,0x10))+bytes(8)+n.to_bytes(4,'big')+bytes(2)
            r=s.execute(1,c,direction='in' if n else 'none',length=n)
            self.assertEqual(r.data,(bytes.fromhex('000000000000000f00000200')+bytes(20))[:n])
            self.assertEqual(r.residual,max(0,n-32))
        before=dma.snapshot()
        for width,write in itertools.product((10,16),(False,True)):
            r=s.execute(0,rw(width,write,0,0));self.assertEqual((r.status,r.serial),(GOOD,None))
        self.assertEqual(dma.snapshot(),before)
        big=Media((1<<32)+17,name='large',kind='hdd')
        d=DmaAdapter(Scheduler(DualPorts(AtaDevice(big))),memory_size=512)
        s=ScsiReference(d)
        self.assertEqual(s.execute(0,bytes((0x25,))+bytes(9),direction='in',length=8).data[:4],bytes.fromhex('ffffffff'))
        c=bytes((0x9e,0x10))+bytes(8)+bytes.fromhex('00000020')+bytes(2)
        self.assertEqual(int.from_bytes(s.execute(0,c,direction='in',length=32).data[:8],'big'),(1<<32)+16)

    def test_malformed_cdb_and_host_phase_are_not_writes(self):
        dma,_=fixture();s=ScsiReference(dma);initial=dma.snapshot()
        for cdb in (bytes((0xff,)),rw(10,True,0)[:-1],
                    bytes((0x2a,0x10))+rw(10,True,0)[2:],
                    rw(16,True,1<<48),rw(10,True,0,9)):
            r=s.execute(0,cdb,direction='out',length=512,data=block(0x55))
            self.assertEqual(r.status,CHECK)
            self.assertEqual(r.residual,512)
            self.assertEqual(dma.snapshot(),initial)
        self.assertEqual(s.execute(0,bytes((0xff,))).sense,ILLEGAL_OPCODE)
        old=tuple(s.sense)
        for args in (
            dict(direction='out',length=511,data=bytes(511)),
            dict(direction='in',length=512),
            dict(direction='out',length=512,data=b''),
            dict(direction='out',length=512,data=bytes(512),timeout=0),
            dict(direction='out',length=512,data=bytes(512),latency=0),
        ):
            with self.assertRaises(ValueError):s.execute(0,rw(10,True,0),**args)
            self.assertEqual(dma.snapshot(),initial);self.assertEqual(tuple(s.sense),old)
        self.assertEqual(s.execute(0,bytes((0x35,2))+bytes(8)).sense,ILLEGAL_FIELD)
        with self.assertRaises(ValueError):ScsiReference(dma,(0,0))
        with self.assertRaises(ValueError):s.execute(True,bytes(6))
        self.assertEqual(dma.snapshot(),initial)

    def test_composite_sense_and_dma_replay(self):
        for mapping in ((0,1),(1,0)):
            dma,media=fixture();s=ScsiReference(dma,mapping)
            media[mapping[0]].fail_next('read','uncorrectable')
            s.execute(1,bytes((0xff,)))
            before=s.snapshot()

            def run():
                return (s.execute(0,rw(10,False,0),direction='in',length=512),
                        sense(s,1),sense(s,0),
                        s.execute(1,rw(16,True,3,2,True),direction='out',length=1024,data=block(0xbc)*2),
                        s.execute(1,rw(10,False,3,2),direction='in',length=1024))

            rows=run();after=s.snapshot()
            self.assertEqual(rows[0].sense,MEDIUM_READ)
            self.assertEqual(rows[1][12],0x20)
            self.assertEqual(rows[2][12],0x11)
            self.assertEqual(rows[-1].data,block(0xbc)*2)
            s.restore(before);self.assertEqual(run(),rows);self.assertEqual(s.snapshot(),after)
            for bad in (replace(before,lun_to_port=tuple(reversed(mapping))),
                        replace(before,lun_to_port=tuple(bool(p) for p in mapping)),
                        replace(before,sense=((5,0x24,0),(False,0,0))),
                        replace(before,sense=((0,0,0),(5,0xff,0))),
                        replace(before,dma=replace(before.dma,memory=b'')),
                        replace(before,dma=replace(before.dma,scheduler=None))):
                with self.assertRaises(ValueError):s.restore(bad)
                self.assertEqual(s.snapshot(),after)

    def test_admission_failures_preserve_data_and_buffer(self):
        dma,_=fixture();s=ScsiReference(dma)
        for suspended in (True,False):
            if suspended:dma.suspend(0)
            else:
                dma.resume(0)
                snap=dma.snapshot()
                dma.restore(replace(snap,scheduler=replace(snap.scheduler,serial=MAX_TICK)))
            before=s.snapshot()
            r=s.execute(0,rw(10,True,0),direction='out',length=512,data=block(0xbc))
            self.assertEqual((r.status,r.detail,r.serial),(None,'suspended' if suspended else 'serial-exhausted',None))
            self.assertEqual(s.snapshot(),before)
