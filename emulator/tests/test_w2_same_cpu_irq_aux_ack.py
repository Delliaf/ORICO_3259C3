"""Source-only controls for virtual acknowledgement and original ISR sites.

The owner original firmware is tested separately by the native same-CPU CLI,
not embedded in tests or silently replaced by synthetic bytes.
"""
import unittest
from emulator.hardware.bus import BusFault
from emulator.tools.w2_same_cpu_irq_full import NativeIrqLoopBus, ISR_SITES, EXT_SITES
from emulator.tools.w2_same_cpu_irq_aux_ack import expected_ack, pinned_code, SOURCE_WRITER

class ExtendedNativeIrqTests(unittest.TestCase):
    def bus(self,status,aux,mode,aux_mode):
        # A narrowly constructed object checks the exact XDATA overlay method.
        # This is NOT a native CPU/boot run; the full CLI is the native oracle.
        b=object.__new__(NativeIrqLoopBus)
        b.irq_active=True
        b._pc=None
        b.tick=7
        b.overlay={0x7ce0:status,0x7cfc:aux}
        b.irq_sites=[]
        b.status_model,b.aux_model=mode,aux_mode
        return b

    def test_original_ISR_aux_sitelist_exact(self):
        self.assertIn((0x8781,"r",0x7cfc),ISR_SITES)
        self.assertIn((0x8784,"r",0x7cfc),ISR_SITES)
        self.assertIn((0x878a,"w",0x7cfc),ISR_SITES)
        self.assertEqual(len(ISR_SITES),23)
        self.assertEqual(len(EXT_SITES),31)
        self.assertNotIn((SOURCE_WRITER+5,"w",0x7cfc),EXT_SITES)

    def test_w1c_and_ordinary_ack_diverge_without_new_irq_request(self):
        cases=(("ordinary",0),("W1C",0x10))
        for mode,expected in cases:
            with self.subTest(mode=mode):
                b=self.bus(0x11,3,mode,"ordinary")
                b._pc=0x872c
                self.assertEqual(b.read(0x7ce0),0x11)
                b._pc=0x8735
                b.write(0x7ce0,1) # literal CPU acknowledge of bit0
                b._pc=0x877d
                b.write(0x7ce0,0)
                self.assertEqual(b.overlay[0x7ce0],expected)
                self.assertEqual(b.irq_sites[-2:],
                    [(7,0x8735,"w",0x7ce0,1),(7,0x877d,"w",0x7ce0,0)])
                self.assertEqual(expected_ack(0x11,mode),expected)
                # The overlay is NOT an interrupt source or a timer.
                self.assertEqual(len([s for s in b.irq_sites if s[2]=="event"]),0)

    def test_original_8784_aux_read_and_878a_ack_under_both_models(self):
        for mode,expected in (("ordinary",1),("W1C",2)):
            with self.subTest(mode=mode):
                b=self.bus(0,3,"ordinary",mode)
                b._pc=0x8781
                self.assertEqual(b.read(0x7cfc),3)
                b._pc=0x8784
                self.assertEqual(b.read(0x7cfc),3)
                b._pc=0x878a
                b.write(0x7cfc,1)
                self.assertEqual(b.overlay[0x7cfc],expected)
                self.assertEqual(tuple(s[1:4] for s in b.irq_sites),
                    ((0x8781,"r",0x7cfc),(0x8784,"r",0x7cfc),
                     (0x878a,"w",0x7cfc)))

    def test_unqualified_opcode_address_direction_is_denied(self):
        b=self.bus(0x11,1,"W1C","ordinary")
        for pc,op,address,value in (
           (0x878A,"r",0x7cfc,None),
           (0x8784,"w",0x7cfc,1),
           (0x872c,"r",0x7ce1,None),
           (0x8735,"w",0x7cd0,1),
           (0x872F,"w",0x7ce0,1),
           (0x878a,"w",0x7cfc,256),
        ):
            with self.subTest(pc=pc,op=op,address=address,value=value):
                b._pc=pc
                original=dict(b.overlay),tuple(b.irq_sites)
                with self.assertRaises((ValueError,BusFault)):
                    b.read(address) if op=="r" else b.write(address,value)
                self.assertEqual((dict(b.overlay),tuple(b.irq_sites)),original)

    def test_original_byte_pins_fail_closed_on_mutation(self):
        b=bytearray(65536)
        for pc,raw in (
           (0x43,"02 87 21"),(0x8663,"d2 af"),
           (0x877e,"90 7c fc e0 60 17 e0 30 e0 13 74 01 f0 e5 34 b4"),
           (0x8795,"c2 7d d2 7c d2 75"),
           (0x858e,"90 7c fc 74 01 f0"),
           (0x8594,"12 de d7"),
           (0x87a3,"32"),
        ):
            a=bytes.fromhex(raw)
            b[pc:pc+len(a)]=a
        self.assertTrue(pinned_code(bytes(b)))
        b[0x878a]^=1
        with self.assertRaises(AssertionError):
            pinned_code(bytes(b))

    def test_ack_formula_and_source_not_automatic(self):
        self.assertEqual(expected_ack(0x11,"ordinary"),0)
        self.assertEqual(expected_ack(0x11,"W1C"),0x10)
        self.assertEqual(expected_ack(0x10,"W1C"),0)
        self.assertEqual(expected_ack(0x13,"W1C"),0x12)
        self.assertEqual(expected_ack(0x02,"W1C"),0x02)
        self.assertEqual(expected_ack(0x00,"W1C"),0)

if __name__=="__main__":
    unittest.main()
