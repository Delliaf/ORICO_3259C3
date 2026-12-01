import csv, json, os, pathlib, unittest
from w1_flow import decoder, trace, analyze, transfer, propagate
from vendor_compare import shifted_pages, crc
ROOT=pathlib.Path(os.environ.get('W01_PHASE2_OUT','out'))
DEC=decoder(os.environ['W01_AUDIT'])
class Tests(unittest.TestCase):
    def test_constant(self):
        c=bytes.fromhex('90F1F47401F00583E4F022');n,e,s=trace(c,DEC,[0]);p=propagate(n,e,[0]);self.assertEqual(p[5],(0xf4,0xf1,1));self.assertEqual(p[9],(0xf4,0xf2,0))
    def test_call_clobber(self):
        c=bytes.fromhex('90F1F4120008F02222');n,e,s=trace(c,DEC,[0]);p=propagate(n,e,[0]);self.assertEqual(p[6],(None,None,None))
    def test_inline_constant(self):
        c=bytearray(0x7d00);c[:8]=bytes.fromhex('127CB5FFAA550022');c[0x7cb5]=0x22;n,e,s=trace(c,DEC,[0],bank=0);self.assertIn((0,7,'inline-constant-return'),e);self.assertNotIn(3,n)
    def test_inline_switch(self):
        c=bytearray(0x7d00);c[:10]=bytes.fromhex('127CE600100100000020');c[0x10]=0x22;c[0x20]=0x22;c[0x7ce6]=0x22;n,e,s=trace(c,DEC,[0],bank=0);self.assertIn((0,0x10,'inline-switch'),e);self.assertIn((0,0x20,'inline-switch'),e);self.assertNotIn(3,n)
    def test_shift_no_imputation(self):
        b=bytes((i%251 for i in range(0x20000)));d=b''.join(b[i+0x400:i+0x1000]+bytes(0x400) for i in range(0,len(b),0x1000));r=shifted_pages(b,d);self.assertTrue(all(x['zero_tail'] and x['equal_shifted_bytes']==3072 for x in r))
    def test_real_registers(self):
        for bank, expected in [(0,{'A1BD':('F0F4','0001'),'A1C7':('F2F4','0000'),'95D6':('F1F4','0000'),'A114':('F3F4','0000'),'5AA2':('F3F4','0001')}),(1,{'22B7':('FC3D','00CF'),'22C6':('F3F4','0001')})]:
            with (ROOT/f'bank{bank}.xram.csv').open() as f:r={x['offset']:(x['address'],x['constant_value']) for x in csv.DictReader(f)}
            for k,v in expected.items():self.assertEqual(r[k],v)
    def test_real_vendor(self):
        r=json.loads((ROOT/'vendor_summary.json').read_text());self.assertEqual(r['mfg_4021']['build'],'4021');self.assertEqual(r['mfg_4020']['build'],'4020');self.assertEqual(r['mfg_4021']['crc'],'6DF93378');self.assertEqual(r['mfg_4020']['crc'],'03A171D1');self.assertEqual(r['first_seven_equal'],20998);self.assertEqual(len(r['verified_related']),6)
if __name__=='__main__':unittest.main(verbosity=2)
