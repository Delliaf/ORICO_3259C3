"""Virtual media safety invariants; no physical I/O."""
import random
import unittest
from dataclasses import replace
from emulator.storage.media import Media,MediaError,SECTOR,ZERO

def block(x):
    return bytes([x])*SECTOR

class MediaTests(unittest.TestCase):
    def assert_error(self,code,fn,*args,**kwargs):
        with self.assertRaises(MediaError) as cm:
            fn(*args,**kwargs)
        self.assertEqual(cm.exception.code,code)
    def test_fua_and_power_loss(self):
        d=Media(8,name='port0',base=block(1)*8)
        d.write(0,block(2)*2)
        d.write(1,block(3),fua=True)
        self.assertEqual(d.read(0,2),block(2)+block(3))
        d.power_loss()
        self.assert_error('offline',d.read,0)
        d.power_on()
        self.assertEqual(d.read(0,2),block(1)+block(3))
        d.write(2,block(4));d.flush();d.power_loss();d.power_on()
        self.assertEqual(d.read(2),block(4))
        self.assertEqual(d.base,block(1)*8)
    def test_cache_disable_failure_and_fault_atomicity(self):
        d=Media(4,name='port0')
        d.write(0,block(5))
        d.fail_next('flush','timeout')
        before=d.snapshot()
        self.assert_error('timeout',d.set_cache,False)
        self.assertEqual(d.snapshot(),replace(before,faults=()))
        d.set_cache(False)
        d.write(1,block(6))
        d.fail_next('write','uncorrectable')
        before=d.snapshot()
        self.assert_error('uncorrectable',d.write,0,block(7),fua=True)
        self.assertEqual(d.snapshot(),replace(before,faults=()))
        d.power_loss();d.power_on()
        self.assertEqual(d.read(0,2),block(5)+block(6))
    def test_bounds_48bit(self):
        n=1<<48;d=Media(n,name='large',cache=False)
        d.write(n-1,block(9));self.assertEqual(d.read(n-1),block(9))
        before=d.snapshot()
        for lba,count in ((-1,1),(n,1),(n-1,2),(0,0),(0,65537),(True,1)):
            self.assert_error('bounds',d.read,lba,count)
        self.assert_error('bounds',d.write,n-1,block(1)*2)
        self.assert_error('invalid-data',d.write,0,b'x')
        self.assertEqual(d.snapshot(),before)
    def test_trim_policy(self):
        d=Media(3,name='ssd',kind='ssd',base=block(1)*3,trim=True)
        d.write(1,block(2));d.fail_next('trim','timeout')
        self.assert_error('timeout',d.trim,1,1)
        self.assertEqual(d.read(1),block(2))
        d.trim(1,1);d.power_loss();d.power_on()
        self.assertEqual(d.read(0,3),block(1)+ZERO+block(1))
        h=Media(3,name='hdd')
        self.assert_error('unsupported',h.trim,0,1)
    def test_independent_ports_and_snapshot_validation(self):
        a=Media(4,name='port0',kind='smr',trim=True)
        b=Media(4,name='port1',kind='ssd',trim=True)
        a.write(0,block(3));b.write(0,block(7));b.flush()
        s=a.snapshot()
        a.fail_next('read','timeout')
        self.assert_error('timeout',a.read,0)
        a.power_loss()
        self.assertEqual(b.read(0),block(7))
        a.restore(s);self.assertEqual(a.read(0),block(3))
        before=b.snapshot()
        with self.assertRaises(ValueError): b.restore(s)
        self.assertEqual(b.snapshot(),before)
        for bad in (replace(s,dirty=((4,ZERO),)),replace(s,cache=False),replace(s,online=False)):
            with self.assertRaises(ValueError): a.restore(bad)
            self.assertEqual(a.snapshot(),s)
    def test_seeded_model_comparison(self):
        rng=random.Random(565)
        d=Media(16,name='oracle',trim=True,base=block(1)*16)
        durable=[block(1)]*16;dirty={}
        for _ in range(1000):
            lba=rng.randrange(16);count=rng.randrange(1,17-lba);op=rng.randrange(6)
            data=[block(rng.randrange(256)) for _ in range(count)]
            if op in (0,1):
                d.write(lba,b''.join(data),fua=op==1)
                for i,v in enumerate(data,lba):
                    if op==0: dirty[i]=v
                    else: durable[i]=v;dirty.pop(i,None)
            elif op==2:
                d.flush()
                for i,v in dirty.items(): durable[i]=v
                dirty.clear()
            elif op==3:
                d.power_loss();d.power_on();dirty.clear()
            elif op==4:
                d.trim(lba,count)
                for i in range(lba,lba+count): durable[i]=ZERO;dirty.pop(i,None)
            else:
                state=d.snapshot();d.write(lba,b''.join(data));d.restore(state)
            self.assertEqual(d.read(0,16),b''.join(dirty.get(i,v) for i,v in enumerate(durable)))
