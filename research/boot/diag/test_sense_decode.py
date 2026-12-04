#!/usr/bin/env python3
import json,unittest,tempfile
from pathlib import Path
from diagnostic_decode import decode
from orico_diagnostics import analyze
class SenseTests(unittest.TestCase):
    def sense(self,k=2):
        b=bytearray(18);b[0]=0x70;b[2]=k;b[3:7]=b'PRIV';b[7]=10;b[8:12]=b'ATE!';b[12:14]=b'\x04\x01';return bytes(b)
    def header(self,n=18):
        b=bytearray(16);b[0]=3;b[2:4]=b'\x12\x34';b[6]=2;b[15]=n;return bytes(b)
    def test_sense(self):
        for k in range(256):
            b=self.sense(k);r=decode('sense_fixed',b);self.assertEqual(r['fields']['sense_key_raw'],f'{k:02x}');self.assertEqual(r['status'],'complete');self.assertFalse(r['live_allowed'])
            self.assertNotIn('50524956',json.dumps(r));self.assertNotIn('41544521',json.dumps(r))
        for n in range(18):self.assertEqual(decode('sense_fixed',self.sense()[:n])['status'],'truncated')
    def test_header(self):
        for n in (0,18):
            b=self.header(n)+(self.sense() if n else b'');self.assertEqual(decode('status_header',b)['status'],'complete')
            for i in range(len(b)):
                self.assertEqual(decode('status_header',b[:i])['status'],'truncated_header' if i<16 else 'truncated')
            self.assertEqual(decode('status_header',b+b'\0\0')['status'],'trailing_bytes')
    def test_alternate(self):
        b=self.header()+bytes([0x42,0,0x87,0,0,0,0,10,0,0,0,0,0x04,0x01,0,0,0,0]);r=decode('alternate_status',b)
        self.assertEqual(r['fields']['alternate_context_status'],'42');self.assertEqual(r['fields']['sense_key_raw'],'87');self.assertEqual(r['status'],'complete')
    def test_reject(self):
        for kind,b in [('sense_fixed',b'\x72'),('sense_fixed',b'\x70'+bytes(7)),('status_header',b'\x04'),('status_header',self.header(17)),('alternate_status',self.header(0))]:
            with self.assertRaises(ValueError):decode(kind,b)
    def test_workbench(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'sense.bin';p.write_bytes(self.header()+self.sense());r=analyze('response',p,'status_header');self.assertEqual(r['analysis']['fields']['sense']['asc'],'04');self.assertEqual(r['live_transport'],'blocked')
if __name__=='__main__':unittest.main()
