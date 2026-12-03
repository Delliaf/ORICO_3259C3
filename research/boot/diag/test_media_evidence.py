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
        blocks=[{'selected_fields':{'candidate_identify_word217_le':'1815','candidate_identify_word169_le':'0100','rotation_words':'0000000000000000','provisioning':'01000000'}}]+[{'selected_fields':{}} for _ in range(11)]
        r['port_comparison']={'schema':'orico.diag.port_compare.v1','atomic':False,'candidate_identify_is_not_fresh_ata_command':True,'physical_mapping_proven':False,'logical_device':r['logical_device'],'passes':[dict(pass_=i,complete=True,blocks=json.loads(json.dumps(blocks))) for i in range(2)]}
        for p in r['port_comparison']['passes']:p['pass']=p.pop('pass_')
    for s in r['steps'][4:]:
        q=s['result'];p=q.get('response',{});n=q['operation']
        if n in m.OPS:s['name']='lun1_'+n
        if n=='vpd_b0':
            b=bytearray(64);b[:4]=bytes.fromhex('00b0003c');b[20:24]=(65472).to_bytes(4,'big');b[24:28]=(1).to_bytes(4,'big');b[28:32]=(1).to_bytes(4,'big');p['raw_hex']=b.hex()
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
    def test_signature(self):
        for version in ('0.3.1','0.5.0'):
            a=m.extract(capture(version))
            x=a['shared_policy_signature']
            self.assertTrue(x['matches_selected_nonzero_branch_constants'])
            self.assertIs(x['historical_candidate_nonzero'],True if version=='0.3.1' else None)
            self.assertFalse(x['actual_runtime_branch_proven'])
            self.assertFalse(x['candidate_owner_attested'])
        for r in (capture(rate=5400),capture(lbpu=False)):
            self.assertFalse(m.extract(r)['shared_policy_signature']['matches_selected_nonzero_branch_constants'])
        for offset in (23,27,31):
            r=capture();p=next(x['result']['response'] for x in r['steps'][4:] if x['result']['operation']=='vpd_b0')
            b=bytearray.fromhex(p['raw_hex']);b[offset]^=1;p['raw_hex']=b.hex()
            self.assertFalse(m.extract(r)['shared_policy_signature']['matches_selected_nonzero_branch_constants'])
        r=capture('0.3.1')
        for q in r['port_comparison']['passes']:q['blocks'][0]['selected_fields']['provisioning']='00000000'
        a=m.extract(r)['shared_policy_signature']
        self.assertTrue(a['matches_selected_nonzero_branch_constants'])
        self.assertFalse(a['historical_candidate_nonzero'])
        r['port_comparison']['passes'][1]['blocks'][0]['selected_fields']['provisioning']='01000000'
        self.assertIsNone(m.extract(r)['shared_policy_signature']['historical_candidate_nonzero'])
    def test_independent_ata_fields(self):
        for rate in (0,1,5400,7200,65535):
            for word in (0,1,2,3,0xffff):
                for flag in (0,1,2):
                    r=capture('0.3.1')
                    for p in r['port_comparison']['passes']:
                        f=p['blocks'][0]['selected_fields']
                        f['candidate_identify_word217_le']=rate.to_bytes(2,'little').hex()
                        f['candidate_identify_word169_le']=word.to_bytes(2,'little').hex()
                        f['provisioning']=bytes([flag,0,0,0]).hex()
                    a=m.extract(r)['historical_projection_comparison']
                    self.assertEqual(a['ata_trim_bit_reported'],bool(word&1))
                    self.assertEqual(a['ata_rotation_class_reported'],m.classify(rate))
                    self.assertEqual(a['candidate_projection_bit_matches'],flag==(word&1))
                    self.assertFalse(a['actual_mode_proven'])
                    self.assertFalse(a['fresh_ata_identify_proven'])
                    self.assertFalse(a['candidate_owner_attested'])
        r=m.extract(capture())['historical_projection_comparison']
        self.assertIsNone(r['ata_trim_bit_reported'])
        self.assertIsNone(r['ata_rotation_class_reported'])
    def test_selected_provenance(self):
        for key,value in (('cdb_hex','00'),('duration_ms',float('nan')),('duration_ms',True),('duration_ms',-1)):
            r=capture()
            q=next(s['result'] for s in r['steps'][4:] if s['result']['operation']=='vpd_b1')
            q[key]=value
            with self.assertRaises(ValueError):m.extract(r)
        r=capture();s=next(s for s in r['steps'][4:] if s['result']['operation']=='vpd_b1')
        s['name']='wrong'
        with self.assertRaises(ValueError):m.extract(r)
        r=capture();r['steps'][7]['host_start_ns']=0
        with self.assertRaises(ValueError):m.extract(r)
        r=capture()
        a,b=[i for i,s in enumerate(r['steps']) if s.get('result',{}).get('operation') in ('vpd_b0','vpd_b1')]
        r['steps'][a]['name'],r['steps'][b]['name']=r['steps'][b]['name'],r['steps'][a]['name']
        r['steps'][a]['result'],r['steps'][b]['result']=r['steps'][b]['result'],r['steps'][a]['result']
        with self.assertRaises(ValueError):m.extract(r)
    def test_workbench(self):
        with tempfile.TemporaryDirectory() as td:
            a=Path(td)/'a.json';b=Path(td)/'b.json';r=capture('0.3.1');r['private']='PRIVATE_SENTINEL';a.write_text(json.dumps(r));b.write_text(json.dumps(capture()))
            x=workbench.analyze('media-evidence',a,catalog=b)
            self.assertTrue(x['analysis']['all_selected_fields_equal'])
            self.assertNotIn('PRIVATE_SENTINEL',json.dumps(x))
            self.assertEqual(x['live_transport'],'blocked')
if __name__=='__main__':unittest.main()
