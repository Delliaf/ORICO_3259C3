import json
import tempfile
import unittest
from pathlib import Path
import smart_media_compare as sm
from test_smart_report import fixture as smart
from test_media_evidence import capture
import orico_diagnostics as workbench


def row(result,name):
    return next(r for r in result['comparisons'] if r['field']==name)


class SmartMediaCompare(unittest.TestCase):
    def test_geometry_and_rotation(self):
        for version in ('0.3.1','0.5.0'):
            a=sm.compare(smart(),capture(version))
            self.assertEqual(row(a,'capacity_bytes')['status'],'equal')
            self.assertEqual(row(a,'logical_block_bytes')['status'],'equal')
            self.assertEqual(row(a,'reported_physical_block_bytes')['status'],'different')
            self.assertEqual(row(a,'rotation_class')['status'],'different')
            self.assertEqual(row(a,'rotation_rpm')['status'],'unresolved')
            self.assertTrue(a['stock_rc16_metadata_pattern_matches'])
            self.assertFalse(a['native_geometry_proven'])
            self.assertFalse(a['same_device_attested'])
            self.assertFalse(a['disk_damage_established'])
            self.assertNotIn('PRIVATE',json.dumps(a))
            if version=='0.3.1':
                self.assertEqual(a['historical_rotation_comparison']['status'],'equal')
            else:self.assertIsNone(a['historical_rotation_comparison'])
        a=sm.compare(smart(),capture(rate=5400,lbpme=True))
        self.assertEqual(row(a,'rotation_rpm')['status'],'equal')
        self.assertFalse(a['stock_rc16_metadata_pattern_matches'])
        self.assertEqual(row(sm.compare(smart(),capture(rate=7200)),'rotation_rpm')['status'],'different')

    def test_smart_command_errors_and_unknown(self):
        for status in (1,2,4,7,9,255):
            a=sm.compare(smart(status),capture('0.3.1'))
            self.assertTrue(all(r['status']=='smart_command_error_reported' for r in a['comparisons']))
            self.assertEqual(a['historical_rotation_comparison']['status'],'smart_command_error_reported')
        a=sm.compare(smart(8),capture(rate=0))
        self.assertEqual(row(a,'rotation_class')['status'],'unresolved')
        self.assertEqual(row(a,'capacity_bytes')['status'],'equal')
        self.assertEqual(row(sm.compare(smart(rate=0),capture(rate=1)),'rotation_class')['status'],'equal')
        minimal={'json_format_version':[1,0],'smartctl':{'exit_status':0}}
        self.assertTrue(all(r['status']=='unresolved' for r in sm.compare(minimal,capture())['comparisons']))

    def test_inconsistent_smart_geometry(self):
        for field,val in (('logical_block_size',0),('physical_block_size',0),('physical_block_size',513)):
            f=smart();f[field]=val
            a=sm.compare(f,capture())
            self.assertTrue(a['smart_geometry_consistency_issues'])
            self.assertTrue(all(row(a,k)['status']=='inconsistent_smart_geometry' for k in sm.FIELDS[:3]))
            self.assertEqual(row(a,'rotation_class')['status'],'different')
        f=smart();f['user_capacity']['blocks']=1
        self.assertIn('smart_capacity_product_disagrees',sm.compare(f,capture())['smart_geometry_consistency_issues'])
        f=smart();f['user_capacity']['bytes']=0
        self.assertIn('zero_capacity_bytes',sm.compare(f,capture())['smart_geometry_consistency_issues'])

    def test_unstable_candidate_and_bad_input(self):
        b=capture('0.3.1')
        b['port_comparison']['passes'][1]['blocks'][0]['selected_fields']['candidate_identify_word217_le']='201c'
        self.assertIsNone(sm.compare(smart(),b)['historical_rotation_comparison'])
        b=capture();b['state']='stopped'
        with self.assertRaises(ValueError):sm.compare(smart(),b)

    def test_workbench(self):
        with tempfile.TemporaryDirectory() as td:
            a=Path(td)/'smart.json';b=Path(td)/'bench.json'
            a.write_text(json.dumps(smart()));b.write_text(json.dumps(capture()))
            x=workbench.analyze('smart',a,catalog=b)
            self.assertEqual(x['analysis']['schema'],'orico.diag.smart_usb_media.compare.v1')
            self.assertEqual(x['live_transport'],'blocked')
            self.assertNotIn('PRIVATE',json.dumps(x))

if __name__=='__main__':unittest.main()
