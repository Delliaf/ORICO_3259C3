import contextlib, io, json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import orico_usb_trial as t
import port_compare as p
import test_orico_usb_trial as old

class PortCompare(unittest.TestCase):
    def test_exact_existing_blocks(self):
        self.assertEqual(len(p.ORDER),12)
        for name in p.ORDER:
            a,n=t.bulk.FIELDS[name]
            self.assertEqual(t.make_cdb(name),(bytes([0xdf,0x10,0,0,n,0,a>>8,a&255,0,0,0,0xfd]),n))
        for field,(a,n) in p.EXTRACTS.items():
            hits=[name for name in p.ORDER if t.bulk.FIELDS[name][0]<=a and a+n<=sum(t.bulk.FIELDS[name])]
            self.assertEqual(len(hits),1,field)
        self.assertEqual(p.selected_fields('ram_block_3780',bytes(range(64)))['candidate_identify_word217_le'],'3233')
        with self.assertRaises(ValueError):p.selected_fields('ram_block_3780',b'')

    def run_mock(self, bay='A', fault=None, profile=True):
        u={**old.U,'instance':'USB\\VID_152D&PID_0561\\TEST'}
        port={**old.P,'device':{**old.P['device'],'pid':'0561','bcdDevice':'0007' if profile else '0008'}}
        d={**old.D,'ancestry':[old.D['instance'],u['instance']]}; calls=[]
        def child(req,timeout):
            if req['op']=='scan':return {'ok':True,'data':{'ports':[port],'usb':[u],'pnp_nodes':[u],'disks':[d],'hub_errors':[],'all_ports':[]}}
            if req['op']=='hub':return {'ok':True,'data':{}}
            k=req['operation'];calls.append(k);_,n=t.make_cdb(k)
            if k in t.bulk.FIELDS:
                b=bytearray(b'Z'*n)
                if k==p.ORDER[0]:b[0x2c:0x30]=bytes.fromhex('152d0561')
                resp=t.decoded_response(k,bytes(b))
            else:resp={'layout_ok':True,'complete':True,'configured_vid':'152d','configured_pid':'0561','signature_ok':True,'chip_id':'0565','advertised_pages':['00','80','83','B0','B1','B2','C1','C3']}
            q={'captured_length':n,'driver_transfer_length':n,'scsi_status':0,'response':resp,'sense':{}}
            if fault and k==fault[0]:
                if fault[1]=='transport':return {'ok':False,'error':'host_timeout'}
                if fault[1]=='short':q['driver_transfer_length']=n-1
                if fault[1]=='status':q.update(scsi_status=2,sense={'key':5})
                if fault[1]=='identity':resp['configured_pid']='0565'
            return {'ok':True,'data':q}
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)/'report.json'
            with patch.object(t,'child',child),patch('builtins.input',side_effect=['SPARE',bay]),patch.object(t.time,'sleep'),patch.object(t.sys,'getwindowsversion',return_value='mock',create=True),contextlib.redirect_stdout(io.StringIO()):t.run_trial(out,port_compare=True)
            r=json.loads(out.read_text()); private=out.with_name('report_PRIVATE_RAM.jsonl'); count=len(private.read_text().splitlines()) if private.exists() else 0
            self.assertNotIn('owner_local_hex',out.read_text()); self.assertNotIn('5a'*64,out.read_text())
            self.assertFalse(any(k in t.ext.FIELDS for k in calls));self.assertFalse(any(k in t.monitor.FIELDS for k in calls))
            return r,calls,count

    def test_both_bays(self):
        for bay in ('A','B'):
            r,calls,count=self.run_mock(bay)
            self.assertEqual(r['state'],'complete');self.assertEqual(len(calls),39);self.assertEqual(count,24)
            self.assertEqual(calls[-24:],list(p.ORDER)*2)
            self.assertEqual(r['bay_owner_label'],bay)
            self.assertFalse(r['port_comparison']['physical_mapping_proven'])
            self.assertTrue(all(x['complete'] for x in r['port_comparison']['passes']))

    def test_stop_on_anomaly(self):
        for kind,state in [('transport','stopped_port_transport_error'),('short','stopped_port_invalid_response'),('status','stopped_port_scsi_error')]:
            r,calls,_=self.run_mock(fault=(p.ORDER[2],kind))
            self.assertEqual(r['state'],state);self.assertEqual(calls[-1],p.ORDER[2]);self.assertEqual(calls.count(p.ORDER[2]),1)
        r,calls,_=self.run_mock(fault=('vpd_b1','status'));self.assertEqual(r['state'],'stopped_scsi_error');self.assertEqual(calls[-1],'vpd_b1')
        r,calls,_=self.run_mock(fault=('xd_config_identity','identity'));self.assertEqual(r['state'],'stopped_identity_mismatch');self.assertEqual(calls[-1],'xd_config_identity')

    def test_gate(self):
        r,calls,count=self.run_mock(profile=False);self.assertEqual(r['state'],'stopped_port_profile_mismatch');self.assertEqual(calls,[])
        r,calls,count=self.run_mock(bay='C');self.assertEqual(r['state'],'cancelled_bay_label');self.assertEqual(calls,[])

if __name__=='__main__':unittest.main()
