import json
import tempfile
import unittest
from pathlib import Path
import media_evidence as m
from test_batch_policy import fixture
import orico_diagnostics as workbench

def capture(version='0.5.0',rate=1,lbpu=True,lbpme=False):
    r=fixture()
    if version=='0.3.1':
        r.update(version=version,trial_mode='single_spare_bay_and_experimental_foreground')
        blocks=[{'selected_fields':{'candidate_identify_word217_le':'1815','candidate_identify_word169_le':'0100','rotation_words':'0000000000000000'}}]+[{'selected_fields':{}} for _ in range(11)]
        r['port_comparison']={'schema':'orico.diag.port_compare.v1','atomic':False,'candidate_identify_is_not_fresh_ata_command':True,'physical_mapping_proven':False,'logical_device':r['logical_device'],'passes':[dict(pass_=i,complete=True,blocks=json.loads(json.dumps(blocks))) for i in range(2)]}
        for p in r['port_comparison']['passes']:p['pass']=p.pop('pass_')
    for s in r['steps'][4:]:
        q=s['result'];p=q.get('response',{});n=q['operation']
        if n=='vpd_b0':
            b=bytearray(64);b[:4]=bytes.fromhex('00b0003c');b[20:24]=(65472).to_bytes(4,'big');b[24:28]=(1).to_bytes(4,'big');p['raw_hex']=b.hex()
        elif n=='vpd_b1':
            b=bytearray.fromhex(p['raw_hex']);b[4:6]=rate.to_bytes(2,'big');p.update(raw_hex=b.hex(),reported_rotation_rate=rate)
        elif n=='vpd_b2':
            b=bytearray.fromhex(p['raw_hex']);b[5]=128 if lbpu else 0;p.update(raw_hex=b.hex(),reported_lbpu=lbpu)
        elif n=='capacity_16':p['lbpm_e']=lbpme
    return r

class MediaEvidence(unittest.TestCase):
    def test_selected(self):
        for rate in (0,1,2,1024,1025,5400,65534,65535):
            for lbpu in (False,True):
                for lbpme in (False,True):
                    r=m.extract(capture(rate=rate,lbpu=lbpu,lbpme=lbpme))
                    self.assertEqual(r['media']['rotation'],rate)
                    self.assertEqual(r['media']['capacity_bytes'],4000787030016)
                    self.assertEqual('unmap_advertised_without_lbpme' in r['observed_disagreements'],lbpu and not lbpme)
                    self.assertFalse(r['actual_trim_support_proven'])
        r=m.extract(capture('0.3.1'))
        self.assertIn('candidate_rotating_but_vpd_non_rotating',r['observed_disagreements'])
        self.assertEqual(r['historical_candidate']['candidate_word217'],5400)
        self.assertFalse(r['historical_candidate']['candidate_owner_attested'])
    def test_compare(self):
        r=m.compare(capture('0.3.1'),capture())
        self.assertTrue(r['all_selected_fields_equal'])
        self.assertFalse(r['same_device_attested'])
        self.assertFalse(m.compare(capture(),capture(rate=5400))['selected_fields_equal']['rotation'])
    def test_unstable(self):
        r=capture('0.3.1')
        r['port_comparison']['passes'][1]['blocks'][0]['selected_fields']['candidate_identify_word217_le']='201c'
        a=m.extract(r)
        self.assertFalse(a['historical_candidate']['two_reported_passes_agree'])
        self.assertIsNone(a['historical_candidate']['candidate_word217'])
        self.assertNotIn('candidate_rotating_but_vpd_non_rotating',a['observed_disagreements'])
    def test_mutations(self):
        for name,key,value in [('vpd_b1','reported_rotation_rate',5400),('vpd_b1','raw_hex','00'),('capacity_16','reported_capacity_bytes',0),('capacity_10','capacity_saturated',False),('vpd_b2','reported_lbpu',1),('vpd_00','advertised_pages',['00'])]:
            r=capture();p=next(s['result']['response'] for s in r['steps'][4:] if s['result']['operation']==name)
            p[key]=value
            with self.assertRaises(ValueError):m.extract(r)
    def test_workbench(self):
        with tempfile.TemporaryDirectory() as td:
            a=Path(td)/'a.json';b=Path(td)/'b.json';r=capture('0.3.1');r['private']='PRIVATE_SENTINEL';a.write_text(json.dumps(r));b.write_text(json.dumps(capture()))
            x=workbench.analyze('media-evidence',a,catalog=b)
            self.assertTrue(x['analysis']['all_selected_fields_equal'])
            self.assertNotIn('PRIVATE_SENTINEL',json.dumps(x))
            self.assertEqual(x['live_transport'],'blocked')
if __name__=='__main__':unittest.main()
