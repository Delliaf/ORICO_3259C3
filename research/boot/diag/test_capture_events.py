import json
import tempfile
import unittest
from datetime import datetime,timedelta,timezone
from pathlib import Path
import capture_events as c
from test_batch_policy import fixture
from test_power_stage import capture
from test_storage_incidents import fixture as event_fixture
import orico_diagnostics as workbench

def timed(r):
    start=datetime(2026,12,1,10,0,tzinfo=timezone.utc)
    r['started_utc']=(start-timedelta(seconds=2)).isoformat()
    for i,step in enumerate(r['steps']):
        t=start+timedelta(seconds=i)
        step['started_utc']=t.isoformat()
        step['host_start_ns']=i*10**9
        step['host_end_ns']=i*10**9+500000000
    r['finished_utc']=(start+timedelta(seconds=len(r['steps']))).isoformat()
    return r

class CaptureEvents(unittest.TestCase):
    def test_overlap(self):
        r=c.correlate(timed(fixture()),event_fixture())
        self.assertEqual(r['event_counts'],{'before_capture':0,'during_capture':4,'after_capture':0})
        self.assertEqual(r['events'][0]['estimated_step_ordinals'],[0])
        self.assertEqual(r['events'][1]['estimated_step_ordinals'],[1])
        self.assertTrue(r['step_estimate_available'])
        self.assertEqual(r['event_window_relation'],'complete_window_reported')
        self.assertFalse(r['actual_ioctl_overlap_proven'])
        self.assertFalse(r['same_host_attested'])
        self.assertFalse(r['causality_established'])
        self.assertNotIn('PRIVATE_SENTINEL',json.dumps(r))
        self.assertNotIn('record_id',json.dumps(r))
    def test_partial_and_clock(self):
        a=timed(capture(1))
        r=c.correlate(a,event_fixture())
        self.assertEqual(r['capture_scope'],'power_stage')
        self.assertFalse(r['capture_complete'])
        a['steps'][2]['started_utc']=a['steps'][1]['started_utc']
        r=c.correlate(a,event_fixture())
        self.assertFalse(r['step_estimate_available'])
        self.assertTrue(all(x['estimated_step_ordinals'] is None for x in r['events']))
    def test_coverage(self):
        e=event_fixture()
        e['window_start_utc']='2026-12-01T10:00:00Z'
        r=c.correlate(timed(fixture()),e)
        self.assertEqual(r['event_window_relation'],'partial_window_reported')
        e['queries'][1]['status']='unavailable';e['queries'][1]['event_count']=0
        e['events']=[x for x in e['events'] if x['provider']!='uaspstor']
        self.assertFalse(c.correlate(timed(fixture()),e)['all_provider_queries_complete_reported'])
        e=event_fixture()
        e['window_start_utc']='2026-12-02T00:00:00Z';e['window_end_utc']='2026-12-03T00:00:00Z'
        e['events']=[]
        for q in e['queries']:q.update(status='no_events',event_count=0)
        r=c.correlate(timed(fixture()),e)
        self.assertEqual(r['event_window_relation'],'disjoint')
        self.assertEqual(r['selected_event_count'],0)
        self.assertFalse(r['event_log_retention_established'])
    def test_invalid_time(self):
        for val in ('2026-12-01T09:00:00Z','2026-12-04T10:00:00Z','2026-12-01T10:00:00+01:00'):
            a=timed(fixture());a['finished_utc']=val
            with self.assertRaises(ValueError):c.correlate(a,event_fixture())
    def test_workbench(self):
        with tempfile.TemporaryDirectory() as td:
            a=Path(td)/'capture.json';b=Path(td)/'events.json'
            a.write_text(json.dumps(timed(fixture())));b.write_text(json.dumps(event_fixture()))
            r=workbench.analyze('capture-events',a,catalog=b)
            self.assertEqual(r['analysis']['selected_event_count'],4)
            self.assertEqual(r['live_transport'],'blocked')
            with self.assertRaises(ValueError):workbench.analyze('capture-events',a)

if __name__=='__main__':unittest.main()
