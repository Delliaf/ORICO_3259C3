import contextlib, io, json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import logical_address as logical
import orico_usb_trial as t
import test_orico_usb_trial as old
import port_compare as p


class LogicalAddress(unittest.TestCase):
    def test_components(self):
        a = dict(port=2,path=0,target=0,lun=1)
        self.assertEqual(logical.summary(a)['logical_lun'],1)
        self.assertIsNone(logical.summary(a)['physical_bay'])
        self.assertFalse(logical.summary(a)['physical_mapping_proven'])
        for k in a:
            for v in (-1,256,False,'0',None):
                with self.assertRaises(ValueError):logical.checked({**a,k:v})
            with self.assertRaises(ValueError):logical.require_match({**a,k:(a[k]+1)%256},a)
        for v in (None,{},[2,0,0,1],{**a,'extra':0}):
            with self.assertRaises(ValueError):logical.checked(v)

    def simulate(self, lun, fault=None):
        u={**old.U,'instance':'USB\\VID_152D&PID_0561\\TEST'}
        port={**old.P,'device':{**old.P['device'],'pid':'0561','bcdDevice':'0007'}}
        disk={**old.D,'ancestry':[old.D['instance'],u['instance']]}; calls=[]
        a=dict(port=2,path=0,target=0,lun=lun)
        def child(req,timeout):
            if req['op']=='scan':return {'ok':True,'data':{'ports':[port],'usb':[u],'pnp_nodes':[u],'disks':[disk],'hub_errors':[],'all_ports':[]}}
            if req['op']=='hub':return {'ok':True,'data':{}}
            name=req['operation'];calls.append(name);_,n=t.make_cdb(name)
            if len(calls)>1:self.assertEqual(req['expected_scsi_address'],a)
            else:self.assertNotIn('expected_scsi_address',req)
            if name in t.bulk.FIELDS:
                b=bytearray(n)
                if name==p.ORDER[0]:b[0x2c:0x30]=bytes.fromhex('152d0561')
                resp=t.decoded_response(name,bytes(b))
            else:resp={'layout_ok':True,'complete':True,'configured_vid':'152d','configured_pid':'0561','signature_ok':True,'chip_id':'0565','advertised_pages':['00','80','83','B0','B1','B2','C1','C3']}
            q={'captured_length':n,'driver_transfer_length':n,'scsi_status':0,'response':resp,'sense':{},'scsi_address':dict(a)}
            if fault=='missing' and len(calls)==1:q.pop('scsi_address')
            if fault=='drift' and len(calls)==2:q['scsi_address']['lun']=lun^1
            return {'ok':True,'data':q}
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)/'report.json'
            with patch.object(t,'child',child),patch('builtins.input',side_effect=['SPARE','']),patch.object(t.time,'sleep'),patch.object(t.sys,'getwindowsversion',return_value='mock',create=True),contextlib.redirect_stdout(io.StringIO()):t.run_trial(out,port_compare=True,foreground_test=True,auto_logical=True)
            return json.loads(out.read_text()),calls

    def test_automatic_both_luns(self):
        for lun in (0,1):
            r,calls=self.simulate(lun)
            self.assertEqual(r['state'],'complete');self.assertEqual(len(calls),39)
            self.assertIsNone(r['bay_owner_label']);self.assertEqual(r['logical_device']['logical_lun'],lun)
            self.assertEqual(r['port_comparison']['logical_device'],r['logical_device'])
            self.assertFalse(r['logical_device']['physical_mapping_proven'])
            self.assertFalse(r['foreground_authorized'])

    def test_missing_and_drift(self):
        for fault,count in [('missing',1),('drift',2)]:
            r,calls=self.simulate(0,fault)
            self.assertEqual(len(calls),count);self.assertNotEqual(r['state'],'complete')
            self.assertTrue(r['steps'][-1]['address_contract_failed'])

if __name__=='__main__':unittest.main()
