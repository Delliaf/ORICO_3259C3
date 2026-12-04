"""Fixtures follow the finalized 050 host step and stage record shapes."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from test_batch_policy import fixture
from trial040 import power_preflight as power
import power_stage as stage
import orico_diagnostics as workbench

def capture(index=None,kind='transport',version='0.5.0'):
    r=fixture()
    r.update(version=version,trial_mode='standard_power_page_preflight')
    r.pop('standard_batch');r.pop('standard_batch_authorized')
    r['steps']=r['steps'][:9]
    for s in r['steps'][4:]:s['name']='lun1_'+s['result']['operation']
    if index is None:
        if version=='0.5.0':r['standard_batch_authorized']=False
        return r
    r['steps']=r['steps'][:index+6];rec=r['power_preflight']
    rec['complete']=False;rec.pop('proposal')
    rec['pages']={n:rec['pages'][n] for n in power.ORDER[:index]}
    s=r['steps'][-1];q=s['result']
    if kind=='transport':
        r['state']='stopped_power_transport_error';s.update(status='error',error={'error':'PRIVATE_TIMEOUT'});s.pop('result')
    elif kind=='address':
        r['state']='stopped_power_transport_error';s.update(status='error',address_contract_failed=True);q['scsi_address']['lun']=1
    elif kind=='status':
        r['state']='stopped_power_scsi_error';s['status']='scsi_status_nonzero';q['scsi_status']=2;q.pop('response')
    elif kind=='invalid':
        r['state']='stopped_power_invalid_response';q['response']['layout_ok']=False
    return r

class PowerStage(unittest.TestCase):
    def test_complete(self):
        for v in ('0.4.0','0.5.0'):
            a=stage.inspect(capture(version=v));self.assertTrue(a['complete'])
            self.assertEqual(a['good'],5);self.assertEqual(a['proposal']['current_timer_raw'],6000)
            self.assertFalse(a['persistence_proven'])
    def test_all_power_stops(self):
        for index in range(4):
            for fault in ('transport','address','status','invalid'):
                for v in ('0.4.0','0.5.0'):
                    with self.subTest(index=index,fault=fault,version=v):
                        a=stage.inspect(capture(index,fault,v))
                        self.assertEqual(a['good'],1+index)
                        self.assertEqual(a['terminal_operation'],power.ORDER[index])
                        self.assertEqual(sum(p is not None for p in a['pages'].values()),index)
                        self.assertIsNone(a['proposal']);self.assertFalse(a['complete'])
                        self.assertNotIn('PRIVATE_TIMEOUT',json.dumps(a))
                        self.assertFalse(a['terminal_cause_established'])
    def test_reject(self):
        for mutation in (
            lambda r:r.update(state='complete'),
            lambda r:r.update(standard_batch_authorized=True),
            lambda r:r['power_preflight'].update(write_performed=True),
            lambda r:r['power_preflight'].update(proposal={}),
            lambda r:r['power_preflight']['pages'].clear(),
            lambda r:r['steps'][-1].update(name='lun1_unknown'),
            lambda r:r['logical_device'].update(physical_bay='A'),
            lambda r:r['target'].update(usb_service='USBSTOR')):
            r=capture(2);mutation(r)
            with self.assertRaises((ValueError,KeyError)):stage.inspect(r)
        r=capture(2,'address');r['steps'][-1]['result']['scsi_address']['lun']=0
        with self.assertRaises(ValueError):stage.inspect(r)
        r=capture(2,'invalid');r['steps'][-1]['result']['response']['layout_ok']=True
        with self.assertRaises(ValueError):stage.inspect(r)
    def test_workbench(self):
        with tempfile.TemporaryDirectory() as td:
            a=Path(td)/'r.json';a.write_text(json.dumps(capture(2)))
            x=workbench.analyze('power-stage',a)
            self.assertEqual(x['analysis']['good'],3);self.assertEqual(x['live_transport'],'blocked')
            with self.assertRaises(ValueError):workbench.analyze('power-stage',a,catalog=a)

if __name__=='__main__':unittest.main()
