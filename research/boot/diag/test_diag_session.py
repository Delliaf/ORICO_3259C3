#!/usr/bin/env python3
import json,unittest
from diag_session import BASE,FIELDS,snapshot,report,compare,correlate,human

def snap(fields=None):return {'baseline_sha256':BASE,'provenance':'synthetic','clock':'shared','time_ns':100,'uncertainty_ns':5,'fields':fields or {}}
def ev(source,clock='shared',time=100,kind='unknown'):return {'source':source,'provenance':'synthetic','clock':clock,'time_ns':time,'uncertainty_ns':5,'kind':kind}
class Tests(unittest.TestCase):
    def test_all_fields_and_lengths(self):
        for key,(_,_,_,n,fmt,*_) in FIELDS.items():
            with self.subTest(key=key):
                f=snapshot(snap({key:'ab'*n}))['fields'][key];self.assertEqual(f['status'],'redacted' if fmt=='private' else 'decoded');self.assertFalse(f['live_allowed']);self.assertFalse(f['physical_confirmed'])
                for bad in ('','zz'*n,'ab'*(n+1)):
                    self.assertEqual(snapshot(snap({key:bad}))['fields'][key]['status'],'invalid_length_or_encoding')
    def test_redaction(self):
        s=snap({'w2_serial':'41'*20,'w2_command':'42'*32,'private_name':'SECRET'});r=json.dumps(snapshot(s));self.assertNotIn('414141414141',r);self.assertNotIn('424242424242',r);self.assertNotIn('SECRET',r);self.assertNotIn('private_name',r)
    def test_compare(self):
        a=snap({'w2_standby':'0100000032','w2_serial':'41'*20});b=snap({'w2_standby':'0000000032','w2_serial':'42'*20});r=compare(a,b);self.assertEqual([x['field'] for x in r['changes']],['w2_standby']);self.assertIn('w2_serial',r['unavailable']);self.assertFalse(r['same_physical_device_verified'])
    def test_domains(self):
        e=[ev('uart',time=100),ev('usb',time=112),ev('sata',clock='sata',time=100),ev('cpu',time=1000)]
        self.assertEqual(correlate(e,2)['nearby_pairs'],[{'event_indices':[0,1],'minimum_gap_ns':2,'causality':'not established'}]);self.assertEqual(correlate(e,1)['nearby_pairs'],[])
    def test_unknown_event(self):
        r=correlate([ev('uart',kind='SECRET')],0);self.assertNotIn('SECRET',json.dumps(r));self.assertEqual(r['events'][0]['kind'],'unknown')
    def test_report(self):
        r=report({'schema':'orico.diag.v1','baseline_sha256':BASE,'snapshots':[snap({'w2_transfer':'01','w2_drain':'80','w2_spi_busy':'01'})],'events':[ev('uart'),ev('usb')],'window_ns':0});self.assertEqual(len(r['observations']),3);self.assertEqual(r['live_transport'],'blocked');self.assertIn('NOT ESTABLISHED',human(r))
    def test_invalid(self):
        for x in ({**snap(),'baseline_sha256':'wrong'},{**snap(),'time_ns':True},{**snap(),'clock':'private'},{**snap(),'provenance':'device_verified'}):
            with self.assertRaises(ValueError):snapshot(x)
        with self.assertRaises(ValueError):report({'schema':'wrong'})
        with self.assertRaises(ValueError):correlate([ev('unknown')],0)
        with self.assertRaises(ValueError):correlate([], -1)
if __name__=='__main__':unittest.main()
