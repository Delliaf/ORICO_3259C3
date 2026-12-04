"""Source-only native ordered-access harness tests; no original input."""
from collections import Counter
from dataclasses import replace
from unittest import TestCase
from emulator.runner import CpuSession
from emulator.tools.w2_caller_native import CallerInputs,OrderedBus,caller_bus,cases


class CallerNativeTests(TestCase):
    def test_reference_matrix_planned(self):
        counts=Counter()
        for psw,inputs in cases(True):
            bus,missing,target=caller_bus(inputs)
            self.assertIn(psw,range(4))
            self.assertEqual(bus.cursor,0)
            bus.validate(bus.snapshot())
            counts[('missing' if missing else 'wait' if target is None else target)]+=1
        self.assertEqual(counts,{'missing':16,'wait':4,0xc6ac:3588,0xdb06:516})
        self.assertEqual(sum(1 for _ in cases()),92)
        for kwargs in (dict(x2=True),dict(readback=1),dict(delay=10),dict(x58=256)):
            args=dict(readback=True,x2=0,x54=0,x58=0,seen=False,delay=2)
            args.update(kwargs)
            with self.assertRaises(ValueError): CallerInputs(**args)

    def test_native_ordered_read_write_and_replay(self):
        # Plain synthetic 8051 code: MOV DPTR,#1234; MOV A,#77;
        # MOVX @DPTR,A; MOVX A,@DPTR; MOVX A,@DPTR (denied).
        code=bytes.fromhex('90 12 34 74 77 f0 e0 e0')
        b=OrderedBus(((5,'w',0x1234,0x77),(6,'r',0x1234,0x77)),{0x1234:0xa5})
        with CpuSession(code,bus=b,ie_map=(),startup_latches='w2-return') as c:
            start=c.snapshot()
            for _ in range(3):self.assertEqual(b.step(c)['reason'],'ok')
            mid=c.snapshot()
            self.assertEqual(b.cursor,1)
            self.assertEqual(b.step(c)['reason'],'ok')
            self.assertEqual(c.state()['sfr'][0x60],0x77)
            self.assertEqual(b.cursor,2)
            finish=c.snapshot()
            f=b.step(c)
            self.assertEqual((f['pc'],f['address'],f['reason']),(7,0x1234,'unmodeled-xdata'))
            trapped=c.snapshot()
            self.assertEqual(trapped.pc,finish.pc)
            self.assertEqual(trapped.iram,finish.iram)
            self.assertEqual(trapped.sfr,finish.sfr)
            self.assertEqual(trapped.bus.tick,finish.bus.tick)
            c.restore(mid)
            self.assertEqual(b.step(c)['reason'],'ok')
            self.assertEqual(c.snapshot(),finish)
            self.assertEqual(b.step(c),f)
            self.assertEqual(c.snapshot(),trapped)
            c.restore(start)
            self.assertEqual(c.snapshot(),start)

    def test_wrong_site_value_and_snapshot_rejection(self):
        code=bytes.fromhex('90 12 34 74 77 f0 e0')
        for wanted in (((4,'w',0x1234,0x77),),((5,'w',0x1234,0x78),),((5,'r',0x1234,0xa5),)):
            b=OrderedBus(wanted,{0x1234:0xa5})
            with CpuSession(code,bus=b,ie_map=(),startup_latches='w2-return') as c:
                for _ in range(2):self.assertEqual(b.step(c)['reason'],'ok')
                self.assertEqual(b.step(c)['reason'],'unmodeled-xdata')
                s=c.snapshot()
                self.assertEqual((b.cursor,b.values[0x1234]),(0,0xa5))
                self.assertEqual(s.bus.sites,(5,))
                for bad in (replace(s.bus,cursor=1),replace(s.bus,sites=()),replace(s.bus,values=((0x1234,0x77),)),replace(s.bus,serial=1)):
                    with self.assertRaises(ValueError):c.restore(replace(s,bus=bad))
                    self.assertEqual(c.snapshot(),s)
                for fn,args in ((b.inject,(((0x1234,0),),)),(b.schedule,(3,0x1234,0))):
                    with self.assertRaises(ValueError):fn(*args)
                    self.assertEqual(c.snapshot(),s)


    def test_pinned_reference_and_differential(self):
        from pathlib import Path
        import tempfile
        from emulator.tools.w2_caller_native import read_reference,compare_reference,matrix_summary,REFERENCE_FIELDS
        ref=read_reference(Path(__file__).resolve().parents[1]/'docs/results/E4A_W2_CALLER_REFERENCE.json')
        self.assertEqual(ref['cases'],8248)
        self.assertTrue(compare_reference(ref,ref)['match'])
        for key in REFERENCE_FIELDS:
            bad=dict(ref);bad[key]=None
            outcome=compare_reference(bad,ref)
            self.assertFalse(outcome['match'])
            self.assertEqual(tuple(outcome['differences']),(key,))
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'wrong.json';p.write_text('{}')
            with self.assertRaises(ValueError):read_reference(p)
        row=(0,True,16,0,0,False,2,'callback',0xc6ac,123,0,'synthetic')
        wait=(0,True,0,0,16,False,None,'wait',0xdcd9,512,1,'synthetic')
        bank=[row,wait]
        summary=matrix_summary([bank,bank])
        self.assertEqual(summary['cases'],4)
        self.assertEqual(summary['steps'],1270)
        self.assertEqual(summary['outcomes'],{'callback':2,'wait':2})
        self.assertEqual(summary['callback_targets'],{'C6AC':2})
        with self.assertRaises(ValueError):matrix_summary([bank,[row]])

