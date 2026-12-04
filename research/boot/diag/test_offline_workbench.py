import json
import tempfile
import unittest
import os
from pathlib import Path
from orico_diagnostics import analyze, export_report, gui, load_json, read_local, local_path
from diag_session import BASE

class Workbench(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
    def tearDown(self): self.tmp.cleanup()
    def put(self, name, data):
        p = self.dir / name
        p.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
        return p
    def check(self, r):
        self.assertEqual(r['live_transport'], 'blocked')
        self.assertEqual(r['root_cause'], 'not established')
    def test_session(self):
        x = {'schema':'orico.diag.v1','baseline_sha256':BASE,'snapshots':[{'baseline_sha256':BASE,'provenance':'synthetic','clock':'cpu','time_ns':0,'uncertainty_ns':0,'fields':{'w2_serial':'41'*20,'w2_transfer':'01'}}]}
        r = analyze('session',self.put('session.json', x)); self.check(r)
        self.assertEqual(r['analysis']['snapshots'][0]['fields']['w2_serial']['status'],'redacted')
        self.assertNotIn('414141414141',json.dumps(r))
    def test_response(self):
        b=bytearray(87); b[1]=0xc3; b[3]=83; b[64:84]=b'A'*20
        r=analyze('response',self.put('reply.bin',bytes(b)));self.check(r)
        self.assertEqual(r['analysis']['fields']['configured_serial'],'[redacted]')
        b=bytes.fromhex('00c1000800')+b'PRIVATE';r=analyze('response',self.put('vpd.bin',b))
        self.assertNotIn('PRIVATE',json.dumps(r))
    def test_timing(self):
        r=analyze('timing',self.put('timing.json',{'gaps_ns':[10000,20000,30000],'rates':[100000,200000]}));self.check(r)
        self.assertEqual(r['analysis']['status'],'ambiguous_candidates')
    def test_native(self):
        x={'image_sha256':BASE,'hardware_validated':False,'mapping':'experimental-flat-offset-0','bank':0,'window':2,'stop':'budget','steps':1,'trace':[{'pc':0xdcd9,'next_pc':0xdcd9,'opcode':0,'reason':'ok','space':'code'}],'xdata_trace':[[0,'read',0x7026,1,'ok']]}
        r=analyze('native',self.put('native.json',x));self.check(r);self.assertEqual(r['analysis']['wait_pc_observations']['DCD9']['count'],1)
    def test_uart(self):
        catalog=os.environ.get('ORICO_LOCAL_CATALOG')
        if not catalog: self.skipTest('verified owner-local catalog not supplied')
        r=analyze('uart',self.put('uart.bin',b'\nclk=01020304050607\r\n@m srst\r\n'),catalog=catalog);self.check(r)
        self.assertEqual(r['analysis']['clock_candidates'][0]['opaque_bytes']['FCE6'],1)
        self.assertTrue(r['analysis']['literal_matches'])
        self.assertNotIn('@m srst',json.dumps(r))
    def test_export(self):
        r=analyze('response',self.put('pair.bin',b'\x12\x34'),'fixed_pair');p=self.dir/'out.json';export_report(p,r)
        self.assertEqual(json.loads(p.read_bytes()),r)
        with self.assertRaises(FileExistsError):export_report(p,r)
        q=self.dir/'out.txt';export_report(q,r,'text');self.assertIn('Response: complete',q.read_text())
    def test_reject(self):
        for b in (b'{"a":1,"a":2}',b'{"a":NaN}'):
            with self.assertRaises(ValueError):load_json(b)
        with self.assertRaises(ValueError):read_local(self.put('large',b'abc'),2)
        with self.assertRaises(ValueError):read_local(self.dir,10)
        with self.assertRaises(ValueError):local_path(r'\\.\PhysicalDrive0')
        with self.assertRaises(ValueError):analyze('live','unused')
    def test_gui(self):
        if not os.environ.get('ORICO_GUI_TEST'): self.skipTest('display not requested')
        root=gui()
        try:root.update_idletasks();root.update();self.assertIn('Offline',root.title())
        finally:root.destroy()

if __name__=='__main__':unittest.main()
