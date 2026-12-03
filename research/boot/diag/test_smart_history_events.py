import json
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
import smart_history_events as h
import orico_diagnostics as workbench
from test_smart_history import snapshot
from test_storage_incidents import fixture

def epoch(s):
    return int(datetime.fromisoformat(s.replace('Z','+00:00')).timestamp())

def pair(a='2026-12-01T10:00:00Z',b='2026-12-01T10:00:04Z'):
    x,y=snapshot(epoch(a)),snapshot(epoch(b))
    y['power_cycle_count']+=1
    return x,y

class SmartHistoryEvents(unittest.TestCase):
    def test_interval(self):
        a,b=pair()
        r=h.correlate(a,b,fixture())
        self.assertEqual(r['event_window_relation'],'full_interval_reported')
        self.assertEqual(r['event_count'],4)
        self.assertEqual(r['event_kind_counts']['surprise_removal'],2)
        self.assertTrue(r['power_cycle_increase_and_removal_cooccurrence'])
        self.assertFalse(r['physical_power_loss_established'])
        self.assertFalse(r['causality_established'])
        self.assertFalse(r['same_host_attested'])
        self.assertNotIn('PRIVATE',json.dumps(r))
        self.assertNotIn('record_id',json.dumps(r))
        b['power_cycle_count']=a['power_cycle_count']
        self.assertFalse(h.correlate(a,b,fixture())['power_cycle_increase_and_removal_cooccurrence'])
        b.pop('power_cycle_count')
        self.assertIsNone(h.correlate(a,b,fixture())['power_cycle_increase_and_removal_cooccurrence'])

    def test_coverage(self):
        a,b=pair('2026-11-30T23:59:59Z','2026-12-01T10:00:03Z')
        r=h.correlate(a,b,fixture())
        self.assertEqual(r['event_window_relation'],'partial_interval_reported')
        self.assertEqual(r['event_count'],3)
        a,b=pair('2026-12-02T00:00:01Z','2026-12-02T01:00:00Z')
        r=h.correlate(a,b,fixture())
        self.assertEqual(r['event_window_relation'],'disjoint')
        self.assertEqual(r['event_count'],0)
        self.assertIsNone(r['power_cycle_increase_and_removal_cooccurrence'])
        self.assertFalse(r['event_log_retention_established'])
        a,b=pair()
        e=fixture()
        q=next(q for q in e['queries'] if q['provider']=='uaspstor')
        q.update(status='unavailable',event_count=0)
        e['events']=[x for x in e['events'] if x['provider']!='uaspstor']
        self.assertFalse(h.correlate(a,b,e)['all_provider_queries_complete_reported'])

    def test_ineligible(self):
        for key in ('serial_number','firmware_version','model_name'):
            a,b=pair()
            b[key]='OTHER_PRIVATE'
            r=h.correlate(a,b,fixture())
            self.assertFalse(r['interval_eligible'])
            self.assertIsNone(r['events_in_reported_interval'])
            self.assertIsNone(r['event_count'])
            self.assertIsNone(r['power_cycle_increase_and_removal_cooccurrence'])
        a,b=pair();b['local_time']=a['local_time']
        self.assertFalse(h.correlate(a,b,fixture())['interval_eligible'])
        e=fixture();e['events'][0]['record_id']=0
        with self.assertRaises(ValueError):h.correlate(*pair(),e)

    def test_workbench(self):
        with tempfile.TemporaryDirectory() as td:
            a,b,c=(Path(td)/n for n in ('a.json','b.json','c.json'))
            x,y=pair()
            for f,obj in ((a,x),(b,y),(c,fixture())):f.write_text(json.dumps(obj))
            r=workbench.analyze('smart-history-events',a,catalog=b,spans=c)
            self.assertEqual(r['analysis']['event_count'],4)
            self.assertEqual(r['live_transport'],'blocked')
            self.assertNotIn('PRIVATE',json.dumps(r))
            with self.assertRaises(ValueError):workbench.analyze('smart-history-events',a,catalog=b)

if __name__=='__main__':unittest.main()
