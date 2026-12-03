import json
import unittest
import tempfile
from pathlib import Path
import smart_report as s
import orico_diagnostics as workbench
from test_standard_storage import rc,vpd,bundle

def fixture(status=0,rate=5400):
    return {'json_format_version':[1,0],'smartctl':{'exit_status':status,'argv':['PRIVATE_SERIAL']},
            'serial_number':'PRIVATE_SERIAL','model_name':'PRIVATE_MODEL','rotation_rate':rate,
            'smart_status':{'passed':True},'user_capacity':{'bytes':4000787030016,'blocks':7814037168},
            'logical_block_size':512,'physical_block_size':4096,'temperature':{'current':38},
            'power_on_time':{'hours':100},'power_cycle_count':4,
            'ata_smart_attributes':{'table':[{'id':i,'name':'PRIVATE_NAME','raw':{'value':i,'string':'PRIVATE_STRING'},'value':100,'worst':99,'thresh':1} for i in range(256)]}}

class SmartReport(unittest.TestCase):
    def test_all_exit_status(self):
        for code in range(256):
            r=s.selected(fixture(code));self.assertEqual(r['invocation_or_command_error_reported'],bool(code&7))
            self.assertEqual(r['reported_health_or_history_bits'],code&248)
            self.assertFalse(r['health_guaranteed'])
            self.assertEqual(len(r['selected_ata_attributes']),12)
            self.assertNotIn('PRIVATE',json.dumps(r))
    def test_rotation(self):
        for rate in range(65536):
            # small fixture: all numeric values, no vendor assumptions
            r=s.selected({'json_format_version':[1,0],'smartctl':{'exit_status':0},'rotation_rate':rate})
            self.assertEqual(r['fields']['rotation']['classification'],'non_rotating' if rate==0 else 'rotating' if 1025<=rate<=65534 else 'unresolved')
    def test_crosscheck(self):
        a=fixture();b=bundle(capacity16=rc(7814037167,512),vpd_b1=vpd(0xb1,b'\0\1'+bytes(58)))
        r=s.compare(a,b)
        self.assertEqual(r['cross_report_disagreements'],['rotating_reported_by_smartctl_non_rotating_by_scsi'])
        self.assertFalse(r['same_device_established'])
        for code in range(1,8):
            self.assertEqual(s.compare(fixture(code),b)['cross_report_disagreements'],[])
        b=bundle(capacity16=rc(1,4096),vpd_b1=vpd(0xb1,(7200).to_bytes(2,'big')+bytes(58)))
        self.assertEqual(len(s.compare(a,b)['cross_report_disagreements']),3)
    def test_invalid(self):
        for path,val in [(('json_format_version',),[2,0]),(('smartctl','exit_status'),256),
            (('smartctl','exit_status'),False),(('rotation_rate',),-1),(('smart_status','passed'),1),
            (('temperature','current'),201),(('user_capacity','bytes'),-1),
            (('ata_smart_attributes','table',1,'id'),0)]:
            x=fixture();p=x
            for key in path[:-1]:p=p[key]
            p[path[-1]]=val
            with self.assertRaises(ValueError):s.selected(x)
    def test_workbench(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'smart.json';p.write_text(json.dumps(fixture()))
            self.assertEqual(workbench.analyze('smart',p)['analysis']['fields']['temperature_c'],38)
            q=Path(td)/'standard.json';q.write_text(json.dumps(bundle(vpd_b1=vpd(0xb1,b'\0\1'+bytes(58)))))
            self.assertTrue(workbench.analyze('smart',p,catalog=q)['analysis']['cross_report_disagreements'])
if __name__=='__main__':unittest.main()
