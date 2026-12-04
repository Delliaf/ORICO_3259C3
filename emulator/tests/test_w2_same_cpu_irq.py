"""Source-only negative controls for exact W2 late virtual IRQ mode."""
from dataclasses import replace
import unittest
from emulator.runner import CpuSession
from emulator.hardware.irq import IRQ,Interrupts
from emulator.tools.w2_same_cpu_irq_full import ISR_SITES,CALLBACK_SITES,EXT_SITES,PRIOR,EXTERNAL,WRITE_ONLY
from emulator.tools.w2_same_cpu_irq_gate import one as origin_one

def original_qualified_state(c):
    s=c.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
    i[0x22]|=1;i[0x6c:0x6e]=bytes((0x7f,0x5d))
    r[1]=0x6f;r[0x28]=0x84
    c.restore(replace(s,iram=bytes(i),sfr=bytes(r)))

class LateVirtualIrqTests(unittest.TestCase):
    def irq(self):return Interrupts([IRQ(0x43,0,'synthetic-vector43')])

    def test_exact_native_source_shape_and_legacy_constructor_rejection(self):
        with self.assertRaises(ValueError):
            CpuSession(bytes(0x7ce0),pc=0x7cdd,ie_map=(('synthetic-vector43',2),),
                       irq=self.irq(),startup_latches='w2-return')
        self.assertIn((0x872c,'r',0x7ce0),ISR_SITES)
        self.assertIn((0x8745,'w',0x35b2),ISR_SITES)
        self.assertIn((0x7f60,'r',0x35b2),CALLBACK_SITES)
        self.assertIn((0xd906,'r',2),CALLBACK_SITES)
        self.assertEqual(len(ISR_SITES),21)
        self.assertEqual(len(CALLBACK_SITES),8)
        self.assertEqual(len(EXT_SITES),29)
        self.assertEqual(len(set(PRIOR)|set(EXTERNAL)|set(WRITE_ONLY)),12)

    def test_early_gate_and_wrong_state_refused_atomically(self):
        with CpuSession(bytes(0x8000),pc=0x7cdd,ie_map=(),startup_latches='w2-return') as c:
            s=c.snapshot()
            with self.assertRaises(ValueError):c.bind_w2_postboot_irq_lab(self.irq())
            self.assertEqual(c.snapshot(),s)
            original_qualified_state(c);s=c.snapshot()
            for alter in (
                replace(s,pc=0x7cea),
                replace(s,sfr=s.sfr[:0x28]+bytes((0x04,))+s.sfr[0x29:]),
                replace(s,iram=s.iram[:0x6c]+bytes((0x86,0x18))+s.iram[0x6e:]),
                replace(s,iram=s.iram[:0x22]+bytes((s.iram[0x22]&~1,))+s.iram[0x23:]),
            ):
                c.restore(alter)
                saved=c.snapshot()
                with self.assertRaises(ValueError):c.bind_w2_postboot_irq_lab(self.irq())
                self.assertEqual(c.snapshot(),saved)
            c.restore(s)

    def test_invalid_virtual_irq_sources_and_pending_requests(self):
        with CpuSession(bytes(0x8000),pc=0x7cdd,ie_map=(),startup_latches='w2-return') as c:
            original_qualified_state(c);s=c.snapshot()
            bad=[
                Interrupts([IRQ(0x42,0,'synthetic-vector43')]),
                Interrupts([IRQ(0x43,1,'synthetic-vector43')]),
                Interrupts([IRQ(0x43,0,'wrong')]),
                Interrupts([IRQ(0x43,0,'synthetic-vector43'),IRQ(0x44,0,'another')]),
            ]
            wrong_pending=self.irq();wrong_pending.request('synthetic-vector43');bad.append(wrong_pending)
            wrong_masked=self.irq();wrong_masked.masked.add('synthetic-vector43');bad.append(wrong_masked)
            for x in bad:
                with self.subTest(irq=x.snapshot()):
                    with self.assertRaises(ValueError):c.bind_w2_postboot_irq_lab(x)
                    self.assertEqual(c.snapshot(),s)

    def test_no_cpu_state_edit_when_late_binding_then_replay(self):
        with CpuSession(bytes(0x8000),pc=0x7cdd,ie_map=(),startup_latches='w2-return') as c:
            original_qualified_state(c)
            before=c.state();before_snapshot=c.snapshot()
            irq=self.irq()
            self.assertEqual(c.bind_w2_postboot_irq_lab(irq),
                             (before['pc'],before['iram'],before['sfr']))
            self.assertEqual(c.state(),before)
            self.assertEqual(c.ie_map,(('synthetic-vector43',2),))
            with self.assertRaises(ValueError):c.restore(before_snapshot)
            with self.assertRaises(ValueError):c.bind_w2_postboot_irq_lab(self.irq())
            irq.request('synthetic-vector43')
            armed=c.snapshot()
            first=c.step()
            self.assertEqual((first['event'],first['reason'],c.pc),
                             ('irq-entry','ok',0x43))
            c.restore(armed)
            self.assertEqual(c.state(),before)
            self.assertEqual(irq.pending,{'synthetic-vector43'})
            self.assertEqual(c.step(),first)

if __name__=="__main__":unittest.main()
