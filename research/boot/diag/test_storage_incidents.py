import copy
import unittest
import json
import tempfile
from pathlib import Path
import orico_diagnostics as workbench
import storage_incidents as s

def fixture():
    rows=[('uaspstor',129,'2026-12-01T10:00:00Z',1,None,2),
          ('disk',153,'2026-12-01T10:00:01Z',2,1,None),
          ('disk',157,'2026-12-01T10:00:03Z',3,1,None),
          ('disk',157,'2026-12-01T10:00:04Z',4,2,None),
          ('ntfs',55,'2026-12-01T10:04:00Z',5,1,None)]
    events=[dict(provider=p,event_id=e,utc=t,record_id=r,disk_number=d,raid_port=port,
                 private='PRIVATE_SENTINEL') for p,e,t,r,d,port in reversed(rows)]
    queries=[dict(provider=p,status='ok' if n else 'no_events',event_count=n)
             for p in s.PROVIDERS for n in [sum(e['provider']==p for e in events)]]
    return dict(schema=s.SCHEMA,window_start_utc='2026-12-01T00:00:00Z',
                window_end_utc='2026-12-02T00:00:00Z',queries=queries,events=events)

class StorageIncidents(unittest.TestCase):
    def test_grouping(self):
        r=s.analyze(fixture())
        self.assertEqual(r['event_count'],5)
        self.assertEqual([e['events'] for e in r['episodes']],[4,1])
        a=r['episodes'][0]
        self.assertTrue(a['reset_or_retry_and_removal_cooccurrence'])
        self.assertEqual(a['reported_disk_numbers'],[1,2])
        self.assertTrue(a['multiple_disk_numbers'])
        self.assertEqual(a['reported_removal_disk_numbers'],[1,2])
        self.assertTrue(a['multiple_reported_disk_removals'])
        self.assertEqual(a['removal_event_span_seconds'],1)
        self.assertEqual(a['first_timeout_or_retry_to_first_removal_seconds'],3)
        # Multiple labels alone must not imply two surprise removals.
        x=fixture(); x['events'][1]['disk_number']=1
        self.assertFalse(s.analyze(x)['episodes'][0]['multiple_reported_disk_removals'])
        # A timeout later than removal gives negative lead, not causal evidence.
        x=fixture(); x['events'][-1]['utc']='2026-12-01T10:00:06Z'
        x['events'][-2]['utc']='2026-12-01T10:00:07Z'
        self.assertEqual(s.analyze(x)['episodes'][0]['first_timeout_or_retry_to_first_removal_seconds'],-3)
        self.assertEqual([e['kind'] for e in a['timeline']],
             ['reset_after_timeout','io_retry','surprise_removal','surprise_removal'])
        self.assertFalse(r['orico_device_attribution_established'])
        self.assertFalse(r['causality_established'])
        self.assertNotIn('PRIVATE_SENTINEL',json.dumps(r))
        self.assertNotIn('record_id',json.dumps(r))
        self.assertEqual(len(s.analyze(fixture(),1)['episodes']),3)

    def test_missing_and_empty(self):
        x=fixture(); x['events']=[]
        for q in x['queries']: q.update(status='no_events',event_count=0)
        r=s.analyze(x);self.assertEqual(r['episodes'],[])
        self.assertTrue(r['all_queries_complete'])
        self.assertFalse(r['event_log_retention_established'])
        x['queries'][0]['status']='unavailable'
        self.assertFalse(s.analyze(x)['all_queries_complete'])

    def test_mutations(self):
        cases=[
            (('schema',),'wrong'),(('queries',0,'status'),'other'),
            (('queries',0,'event_count'),False),(('queries',0,'event_count'),2),
            (('queries',0,'provider'),'other'),(('events',0,'provider'),'uaspstor'),
            (('events',0,'event_id'),129),(('events',0,'utc'),'2026-12-01T10:04:00'),
            (('events',0,'utc'),'2026-12-01T10:04:00+01:00'),
            (('events',0,'utc'),'2026-12-03T00:00:00Z'),
            (('events',0,'record_id'),4),(('events',0,'record_id'),0),(('events',0,'disk_number'),True),
            (('events',0,'raid_port'),-1),(('window_end_utc',),'2027-01-01T00:00:00Z')]
        for path,val in cases:
            with self.subTest(path=path):
                x=fixture();p=x
                for key in path[:-1]:p=p[key]
                p[path[-1]]=val
                with self.assertRaises(ValueError):s.analyze(x)
        x=fixture();x['queries'].pop()
        with self.assertRaises(ValueError):s.analyze(x)
        for gap in (0,-1,True,3601):
            with self.assertRaises(ValueError):s.analyze(fixture(),gap)

    def test_truncation(self):
        x=fixture()
        x['events']=[dict(provider='disk',event_id=153,utc='2026-12-01T10:00:00Z',record_id=i+1,disk_number=1,raid_port=None) for i in range(500)]
        for q in x['queries']:q.update(status='truncated' if q['provider']=='disk' else 'no_events',event_count=500 if q['provider']=='disk' else 0)
        r=s.analyze(x); self.assertFalse(r['all_queries_complete'])
        self.assertEqual(r['event_count'],500)
        x['events'].append(dict(x['events'][0],record_id=501))
        with self.assertRaises(ValueError):s.analyze(x)

    def test_workbench(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'events.json';p.write_text(json.dumps(fixture()))
            r=workbench.analyze('incidents',p)
            self.assertEqual(r['analysis']['event_count'],5)
            self.assertEqual(r['live_transport'],'blocked')
            self.assertNotIn('PRIVATE_SENTINEL',json.dumps(r))
            with self.assertRaises(ValueError):workbench.analyze('incidents',p,catalog=p)

if __name__=='__main__':unittest.main()
