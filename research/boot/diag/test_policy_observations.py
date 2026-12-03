import json
import tempfile
import unittest
from pathlib import Path
import policy_observations as p
from test_batch_policy import fixture,response
from test_partial_batch import stopped
import orico_diagnostics as workbench

def row(result,label,field):
    return next(x for x in result['comparisons'] if (x['page_control'],x['field'])==(label,field))

class PolicyObservations(unittest.TestCase):
    def test_complete(self):
        r=p.selected(fixture())
        self.assertTrue(r['complete'])
        self.assertEqual(r['selected']['current']['wce']['agreed_value'],True)
        self.assertEqual(r['selected']['changeable']['standby_timer_raw']['agreed_value'],0xffffffff)
        self.assertEqual(r['selected']['changeable']['meaning'],'changeability_mask')
        x=p.compare(fixture(),fixture(enabled=0,wce=False,timer=0))
        changed=[(r['page_control'],r['field']) for r in x['comparisons'] if r['classification']=='agreed_reported_value_changed']
        self.assertEqual(changed,[('current','standby_z'),('current','standby_timer_raw'),('current','wce')])
        self.assertFalse(x['runtime_policy_attested'])
        self.assertFalse(x['persistence_proven'])
        self.assertFalse(x['same_device_attested'])
    def test_partial(self):
        for i in range(5,51):
            a=stopped(i)[0]
            x=p.compare(fixture(),a)
            self.assertFalse(x['second']['complete'])
            self.assertFalse(x['causality_established'])
            self.assertEqual(len(x['comparisons']),16)
            self.assertFalse(any(r['classification'] in ('agreed_reported_value_changed','single_width_difference') for r in x['comparisons']))
        x=p.compare(fixture(enabled=0),stopped(5)[0])
        self.assertEqual(row(x,'current','standby_z')['classification'],'single_width_difference')
        self.assertEqual(row(x,'current','wce')['classification'],'unresolved_no_common_width')
        self.assertIsNone(row(x,'current','standby_z')['after']['agreed_value'])
    def test_disagreement_and_unsupported(self):
        a=fixture();response(a,'std_mode6_08_0')['wce']=False
        x=p.compare(a,fixture())
        self.assertEqual(row(x,'current','wce')['classification'],'unresolved_width_disagreement')
        self.assertIsNone(row(x,'current','wce')['before']['agreed_value'])
        a=fixture();name='std_mode6_08_0'
        step=next(s for s in a['steps'][4:] if s['result']['operation']==name)
        q=step['result'];q.pop('response');q.update(scsi_status=2,sense=dict(response_code='70',key=5,asc=36,ascq=0))
        step['status']='scsi_status_nonzero'
        next(r for r in a['standard_batch']['rows'] if r['operation']==name)['state']='unsupported_reported'
        x=p.compare(a,fixture(wce=False))
        self.assertEqual(row(x,'current','wce')['classification'],'single_width_difference')
    def test_workbench(self):
        with tempfile.TemporaryDirectory() as td:
            a=Path(td)/'a.json';b=Path(td)/'b.json';z=stopped(5)[0];z['private']='PRIVATE_SENTINEL';a.write_text(json.dumps(z));b.write_text(json.dumps(fixture(enabled=0)))
            x=workbench.analyze('policy-evidence',a,catalog=b)
            self.assertEqual(row(x['analysis'],'current','standby_z')['classification'],'single_width_difference')
            self.assertNotIn('PRIVATE_SENTINEL',json.dumps(x))
            self.assertFalse(x['analysis']['physical_standby_proven'])
            self.assertEqual(workbench.analyze('policy-evidence',a)['analysis']['complete'],False)
            with self.assertRaises(ValueError):workbench.analyze('policy-evidence',a,spans=b)

if __name__=='__main__':unittest.main()
