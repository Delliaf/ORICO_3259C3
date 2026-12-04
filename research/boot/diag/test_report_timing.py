import json
import tempfile
import unittest
from pathlib import Path
import report_timing as t
from test_batch_policy import fixture
from test_partial_batch import stopped
import orico_diagnostics as workbench

def timed(report):
    for i,step in enumerate(report['steps']):
        step['host_start_ns']=i*3000000000
        step['host_end_ns']=step['host_start_ns']+2500000000
        q=step.get('result',{})
        if i>=4 and step['status'] in ('scsi_good','scsi_status_nonzero'):
            if q['scsi_status'] and q['operation'].endswith('_0'):q['duration_ms']=1
            step['elapsed_ms']=q['duration_ms']+200
    return report

class Timing(unittest.TestCase):
    def test_complete(self):
        r=t.analyze(timed(fixture()))
        self.assertEqual(r['good']['count'],35)
        self.assertEqual(r['fast_rejection']['count'],4)
        self.assertEqual(r['slow_rejection']['count'],12)
        self.assertEqual(r['slow_rejection']['outside_ioctl_ms']['median'],200)
        self.assertEqual(r['slow_rejection']['ioctl_ms']['median'],2001)
        self.assertEqual(len(r['rejected_mode_groups']),4)
        self.assertTrue(all(x['slow_controls']==[1,2,3] for x in r['rejected_mode_groups']))
        self.assertFalse(r['driver_firmware_attribution_established'])
    def test_partial_excludes_terminal(self):
        for i in (5,20,50):
            r=t.analyze(timed(stopped(i)[0]))
            self.assertEqual(len(r['rows']),i)
            self.assertFalse(r['complete'])
            self.assertNotIn(r['terminal_operation'],[x['operation'] for x in r['rows']])
            self.assertFalse(r['terminal_timing_included'])
    def test_invalid_times(self):
        for val in (True,-1,float('nan'),float('inf'),0,2501):
            r=timed(fixture());r['steps'][4]['elapsed_ms']=val
            with self.assertRaises(ValueError):t.analyze(r)
        r=timed(fixture());r['steps'][4]['elapsed_ms']=0.299
        self.assertEqual(t.analyze(r)['rows'][0]['outside_ioctl_ms'],0)
    def test_workbench(self):
        with tempfile.TemporaryDirectory() as td:
            a=Path(td)/'a.json';r=timed(fixture());r['private']='PRIVATE_SENTINEL';a.write_text(json.dumps(r))
            x=workbench.analyze('batch-timing',a)
            self.assertEqual(x['analysis']['slow_rejection']['count'],12)
            self.assertNotIn('PRIVATE_SENTINEL',json.dumps(x))
            self.assertEqual(x['live_transport'],'blocked')
            with self.assertRaises(ValueError):workbench.analyze('batch-timing',a,catalog=a)

if __name__=='__main__':unittest.main()
