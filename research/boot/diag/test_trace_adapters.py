#!/usr/bin/env python3
"""Offline synthetic and owner-local catalog tests; native schema pin, no device access."""
import argparse,json,unittest
from pathlib import Path
from trace_adapters import BASE,native,uart,clocks
from diag_session import report
CAT=None
class Tests(unittest.TestCase):
    def test_clock_fields(self):
        for k in range(256):
            vals=bytes((k+17*i)&255 for i in range(7));r=clocks(b'\n\rclk='+vals.hex().upper().encode()+b'\n')[0]
            self.assertEqual(r['status'],'candidate_complete');self.assertEqual(list(r['opaque_bytes'].values()),list(vals));self.assertFalse(r['physical_baud_confirmed'])
    def test_clock_partial(self):
        for n in range(20):
            r=clocks(b'clk='+b'A'*n)[0];self.assertEqual(r['status'],'partial' if n<14 else 'candidate_complete' if n==14 else 'overlong');self.assertEqual('opaque_bytes' in r,n==14)
        self.assertEqual(clocks(b'notclk=12345678901234'),[])
    def fixture(self):
        a={'pc':0xdcd9,'next_pc':0xdcdb,'opcode':0xe5,'reason':'ok','space':'none','address':None,'write':None,'detail':'PRIVATE'}
        return {'image_sha256':BASE,'bank':0,'window':2,'hardware_validated':False,'mapping':'experimental-flat-offset-0','stop':'budget','steps':2,'trace':[a,{**a,'pc':0xdcdb}],'xdata_trace':[[0,'read',0x7026,1,'ok'],[1,'event',0x7026,0,'ok'],[1,'read',0x34e0,65,'ok']]}
    def test_native(self):
        r=native(self.fixture());self.assertEqual(len(r['wait_pc_observations']),2);self.assertEqual(r['selected_bus_observations']['7026']['last_observed_value'],0);self.assertNotIn('PRIVATE',json.dumps(r));self.assertNotIn('34E0',json.dumps(r));self.assertNotIn('time_ns',json.dumps(r))
    def test_native_invalid(self):
        for key,val in [('image_sha256','bad'),('hardware_validated',True),('bank',True),('window',0),('trace',None),('xdata_trace',[[2,'read',0,0,'ok'],[1,'read',0,0,'ok']])]:
            with self.assertRaises(ValueError):native({**self.fixture(),key:val})
    def test_uart(self):
        if CAT is None:self.skipTest('owner-local catalog not supplied')
        raw=b'\n\r@m srst\n\rclk=01020304050607\n';r=uart(raw,CAT)
        self.assertTrue(r['literal_matches']);self.assertEqual(r['events'],[]);self.assertEqual(len(r['clock_candidates']),1)
        r=uart(raw,CAT,[dict(start=0,end=len(raw),start_ns=100,end_ns=200,uncertainty_ns=10,clock='shared')],'synthetic')
        self.assertTrue(r['events']);self.assertTrue(all(x['time_ns']==150 and x['uncertainty_ns']==60 and x['kind']=='unknown' for x in r['events']))
        self.assertNotIn('@m srst',json.dumps(r))
        s=report({'schema':'orico.diag.v1','baseline_sha256':BASE,'events':r['events'],'window_ns':0});self.assertEqual(len(s['timeline']['events']),len(r['events']))
        with self.assertRaises(ValueError):uart(raw,CAT+b' ')
        with self.assertRaises(ValueError):uart(raw,CAT,[dict(start=0,end=len(raw),start_ns=200,end_ns=100,uncertainty_ns=0,clock='shared')])
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--catalog',type=Path);a=p.parse_args();CAT=a.catalog.read_bytes() if a.catalog else None;unittest.main(argv=['test_trace_adapters'])
