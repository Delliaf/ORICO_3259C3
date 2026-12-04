import json
import tempfile
import unittest
from pathlib import Path
import smart_history as h
import orico_diagnostics as workbench
from test_smart_report import fixture

def snapshot(t=1000):
    a=fixture()
    a.update(firmware_version='PRIVATE_FW',device={'protocol':'ATA','name':'PRIVATE_PATH'},local_time={'time_t':t})
    return a

class SmartHistory(unittest.TestCase):
    def test_numeric_changes(self):
        a,b=snapshot(),snapshot(4600)
        b['power_on_time']['hours']+=1
        b['power_cycle_count']+=2
        b['ata_smart_attributes']['table'][199]['raw']['value']+=4
        b['ata_smart_attributes']['table'][188]['raw']['value']=0
        r=h.compare(a,b)
        self.assertEqual(r['comparison_gate'],'comparable_reported_observations')
        self.assertEqual(r['reported_interval_seconds'],3600)
        self.assertEqual(r['reported_power_counters']['power_cycle_count']['numeric_difference'],2)
        self.assertEqual(r['reported_power_counters']['power_on_hours']['numeric_difference'],1)
        attrs={q['id']:q for q in r['selected_attribute_changes']}
        self.assertEqual(attrs[199]['raw_numeric']['numeric_difference'],4)
        self.assertEqual(attrs[188]['raw_numeric']['status'],'decreased')
        self.assertFalse(r['counter_wrap_or_reset_established'])
        self.assertFalse(r['physical_power_loss_established'])
        self.assertFalse(r['same_device_attested'])
        self.assertNotIn('PRIVATE',json.dumps(r))

    def test_gate(self):
        for key in ('model_name','serial_number','firmware_version'):
            b=snapshot(2000);b[key]='DIFFERENT_PRIVATE'
            r=h.compare(snapshot(),b)
            self.assertEqual(r['comparison_gate'],'reported_identity_or_geometry_differs')
            self.assertIsNone(r['reported_power_counters']['power_cycle_count']['numeric_difference'])
            self.assertNotIn('DIFFERENT_PRIVATE',json.dumps(r))
            b.pop(key)
            self.assertEqual(h.compare(snapshot(),b)['comparison_gate'],'incomplete_identity_or_geometry')
        b=snapshot(2000);b['user_capacity']['bytes']+=512;b['user_capacity']['blocks']+=1
        self.assertEqual(h.compare(snapshot(),b)['comparison_gate'],'reported_identity_or_geometry_differs')
        b=snapshot(2000);b['device']['protocol']='SCSI'
        self.assertEqual(h.compare(snapshot(),b)['comparison_gate'],'ata_protocol_not_established')
        for status in (1,2,4,7,255):
            b=snapshot(2000);b['smartctl']['exit_status']=status
            self.assertEqual(h.compare(snapshot(),b)['comparison_gate'],'command_error_reported')
        b=snapshot(2000);b['smartctl']['exit_status']=8
        self.assertEqual(h.compare(snapshot(),b)['comparison_gate'],'comparable_reported_observations')

    def test_missing_and_order(self):
        for t in (1000,999):
            self.assertEqual(h.compare(snapshot(),snapshot(t))['comparison_gate'],'time_order_unresolved')
        b=snapshot(2000);b.pop('local_time')
        self.assertEqual(h.compare(snapshot(),b)['time_order'],'missing')
        b=snapshot(2000);b.pop('power_cycle_count')
        b['ata_smart_attributes']['table']=[]
        r=h.compare(snapshot(),b)
        self.assertEqual(r['reported_power_counters']['power_cycle_count']['status'],'missing')
        self.assertTrue(all(x['raw_numeric']['numeric_difference'] is None for x in r['selected_attribute_changes']))
        for t in (False,-1,253402300800):
            b=snapshot();b['local_time']['time_t']=t
            with self.assertRaises(ValueError):h.compare(snapshot(),b)

    def test_geometry_consistency(self):
        for key,value in (('logical_block_size',0),('physical_block_size',513)):
            b=snapshot(2000);b[key]=value
            r=h.compare(snapshot(),b)
            self.assertEqual(r['comparison_gate'],'inconsistent_reported_geometry')
            self.assertIsNone(r['reported_power_counters']['power_on_hours']['numeric_difference'])
        b=snapshot(2000);b['user_capacity']['blocks']=1
        self.assertEqual(h.compare(snapshot(),b)['comparison_gate'],'inconsistent_reported_geometry')
        self.assertEqual(h.compare(snapshot(),snapshot(253402300799))['reported_time_utc'][1],'9999-12-31T23:59:59+00:00')
    def test_workbench(self):
        with tempfile.TemporaryDirectory() as td:
            a=Path(td)/'a.json';b=Path(td)/'b.json'
            a.write_text(json.dumps(snapshot()));b.write_text(json.dumps(snapshot(2000)))
            r=workbench.analyze('smart',a,catalog=b)
            self.assertEqual(r['analysis']['schema'],'orico.diag.smart_history.v1')
            self.assertEqual(r['live_transport'],'blocked')
            self.assertNotIn('PRIVATE',json.dumps(r))

if __name__=='__main__':unittest.main()
