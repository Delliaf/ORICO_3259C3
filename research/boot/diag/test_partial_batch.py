"""Tests for strictly scoped stopped 050 sessions; synthetic only."""
import copy
import unittest
import json
import tempfile
from pathlib import Path
import verify_report050 as v
import orico_diagnostics as workbench
from test_batch_policy import fixture


def stopped(index, kind='transport'):
    # index is the ordinal of the terminal SCSI query (zero based).
    r=fixture()
    q=r['steps'][index+4]['result']
    name=q['operation']
    r['steps']=r['steps'][:index+5]
    for s in r['steps'][4:]:
        s['name']='lun1_'+s['result']['operation']
    r['standard_batch']['rows']=r['standard_batch']['rows'][:index-5]
    r['standard_batch']['complete']=False
    e=r['steps'][-1]
    if kind=='transport':
        r['state']='stopped_standard_transport_error'
        e['status']='error';e.pop('result')
        e['error']={'fatal':True,'error':'PRIVATE_TIMEOUT'}
    elif kind=='address':
        r['state']='stopped_standard_transport_error'
        e['status']='error';e['address_contract_failed']=True
        q['scsi_address']['lun']=1
    elif kind=='status':
        r['state']='stopped_standard_scsi_error'
        e['status']='scsi_status_nonzero';q['scsi_status']=8
        q.pop('response',None);q['sense']={}
    elif kind=='invalid':
        r['state']='stopped_standard_invalid_response'
        e['status']='scsi_good';q['scsi_status']=0;q['sense']={}
        q['response']={'length':0,'layout_ok':False}
        q['captured_length']=0;q['driver_transfer_length']=0
    return r,name


class PartialBatch(unittest.TestCase):
    def test_all_stops(self):
        for index in range(5,51):
            for kind in ('transport','address','status','invalid'):
                with self.subTest(index=index,kind=kind):
                    r,name=stopped(index,kind)
                    x=v.inspect(r,partial=True)
                    self.assertEqual(x['successful_prefix_queries'],index)
                    self.assertEqual(x['good']+x['rejected'],index)
                    self.assertEqual(x['terminal_operation'],name)
                    self.assertFalse(x['complete'])
                    self.assertFalse(x['terminal_cause_established'])
                    self.assertFalse(x['live_authorized'])
                    self.assertNotIn('PRIVATE_TIMEOUT',json.dumps(x))
                    if index==5:
                        self.assertIsNone(x['planned_query_count'])
                        self.assertIsNone(x['not_attempted_operations'])
                    else:
                        self.assertEqual(x['planned_query_count'],51)
                        self.assertEqual(len(x['not_attempted_operations']),50-index)
    def test_reject_contradictions(self):
        mutations=[
            lambda r:r.update(state='complete'),
            lambda r:r.update(standard_batch_authorized=False),
            lambda r:r['standard_batch'].update(complete=True),
            lambda r:r['standard_batch'].update(write_performed=True),
            lambda r:r['standard_batch']['rows'].pop(),
            lambda r:r['steps'][-1].update(name='lun1_unknown'),
            lambda r:r['steps'][4]['result'].update(scsi_status=True),
            lambda r:r['steps'][4]['result']['scsi_address'].update(lun=1),
            lambda r:r['steps'][-1].pop('error'),
            lambda r:r['steps'][-1].update(status='ok'),
            lambda r:r['steps'][-1].update(host_end_ns=0),
            lambda r:r['power_preflight']['proposal'].update(write_performed=True),
        ]
        for change in mutations:
            r,_=stopped(24);change(r)
            with self.assertRaises((ValueError,KeyError)):v.inspect(r,partial=True)
        r,_=stopped(24,'address')
        r['steps'][-1]['result']['scsi_address']['lun']=0
        with self.assertRaises(ValueError):v.inspect(r,partial=True)
        r,_=stopped(24,'status')
        r['steps'][-1]['result'].update(scsi_status=2,sense=dict(response_code='70',key=5,asc=36,ascq=0))
        with self.assertRaises(ValueError):v.inspect(r,partial=True)
        r,_=stopped(24,'invalid')
        q=r['steps'][-1]['result'];q['captured_length']=q['driver_transfer_length']=q['requested']
        q['response']['layout_ok']=True
        with self.assertRaises(ValueError):v.inspect(r,partial=True)
    def test_complete_stays_strict(self):
        self.assertEqual(v.inspect(fixture())['scsi_queries'],51)
        with self.assertRaises(ValueError):v.inspect(fixture(),partial=True)
        with self.assertRaises(ValueError):v.inspect(stopped(50)[0])
    def test_workbench(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'stopped.json';p.write_text(json.dumps(stopped(30)[0]))
            r=workbench.analyze('batch-partial',p)
            self.assertEqual(r['analysis']['successful_prefix_queries'],30)
            self.assertEqual(r['live_transport'],'blocked')
            self.assertNotIn('PRIVATE_TIMEOUT',json.dumps(r))
            with self.assertRaises(ValueError):workbench.analyze('batch-partial',p,catalog=p)
            with self.assertRaises(ValueError):workbench.analyze('batch',p)

if __name__=='__main__':unittest.main()
