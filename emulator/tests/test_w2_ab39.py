import unittest
from dataclasses import replace
from emulator.hardware.bus import BusFault
from emulator.tools.w2_ab39 import TransferBus,NEW,DATA,contract

class TransferTests(unittest.TestCase):
    def act(self,b,pc,op,a,v=0):
        b._pc=pc
        try:
            if op=='w':return b.write(a,v)
            return b.read(a)
        finally:b._pc=None

    def begin(self,b):
        # Synthetic unit fixture only: native compare() requires actual reset.
        b.transaction=2;b.reply_position=4
        for i,v in enumerate(b.reply):b.values[0x7150+i]=v
        b.trace.append((0,'write',0x3480,0,'ok'))
        self.assertEqual(self.act(b,0xab3c,'r',0x4ff8),b.config)

    def advance(self,b,stop):
        while b.cursor<stop:
            pc,op,a,v=b.contract[b.cursor]
            self.assertNotEqual(op,'wait')
            self.act(b,pc,op,a,v)

    def test_exact_fresh_transfer_and_snapshot(self):
        data=bytes(range(8));b=TransferBus(bytes.fromhex('1c000000'),1,(1,3),data)
        self.begin(b)
        ready=next(i for i,e in enumerate(b.contract) if e[1]=='ready')
        self.advance(b,ready);s=b.snapshot()
        self.assertFalse(b.fresh)
        with self.assertRaises(BusFault):self.act(b,0xab68,'r',0x3601)
        self.advance(b,len(b.contract))
        self.assertTrue(b.fresh);self.assertEqual(bytes(b.values[0x3600+i] for i in range(8)),data)
        self.assertEqual(bytes(b.values[0x34a5+i] for i in range(4)),data[1:5])
        end=b.snapshot();b.restore(s)
        with self.assertRaises(BusFault):self.act(b,0xab68,'r',0x3601)
        self.advance(b,len(b.contract));self.assertEqual(b.snapshot(),end)

    def test_missing_data_never_reads_cleared_ram(self):
        b=TransferBus(bytes(4),0)
        self.begin(b);self.advance(b,len(b.contract))
        self.assertFalse(b.fresh)
        self.assertEqual(b.values[0x3601],0)
        with self.assertRaises(BusFault):self.act(b,0xab68,'r',0x3601)
        for a in NEW|DATA:
            with self.assertRaises(ValueError):b.inject(((a,0),))
            with self.assertRaises(ValueError):b.schedule(1,a,0)
        with self.assertRaises(ValueError):b.restore(replace(b.snapshot(),fresh=True))

    def test_fail_closed_scope(self):
        b=TransferBus(bytes(4),0,(None,0))
        with self.assertRaises(BusFault):self.act(b,0xab3c,'r',0x4ff8)
        with self.assertRaises(BusFault):self.act(b,0xd1ee,'w',0x7162)
        self.begin(b)
        with self.assertRaises(BusFault):self.act(b,0xab49,'w',0x347f,1)
        with self.assertRaises(BusFault):self.act(b,0xab48,'w',0x347f,0)
        self.advance(b,len(b.contract)-1)
        s=b.snapshot()
        for _ in range(8):self.assertEqual(self.act(b,0xdee1,'r',0x714c),1)
        end=b.snapshot();b.restore(s)
        for _ in range(8):self.assertEqual(self.act(b,0xdee1,'r',0x714c),1)
        self.assertEqual(b.snapshot(),end)
        for bad in (replace(end,cursor=999),replace(end,activation_trace=0),replace(end,fresh=True)):
            with self.assertRaises(ValueError):b.restore(bad)

    def test_input_types(self):
        for args in ((bytes(4),True),(bytes(4),1,(True,0)),(bytes(4),1,(0,0),bytes(4)),(bytes(4),1,(0,0),None,'other')):
            with self.assertRaises(ValueError):TransferBus(*args)

if __name__=='__main__':unittest.main()
