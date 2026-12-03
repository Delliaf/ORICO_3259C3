import contextlib, io, json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import foreground_diag as f
import orico_usb_trial as t
import test_orico_usb_trial as old
import port_compare as p


class Foreground(unittest.TestCase):
    def test_exact_cdb(self):
        expected = [0x7054, 0x7e10, 0x7e08, 0x7e27, 0x5008]
        self.assertEqual([a for a, _ in f.FIELDS.values()], expected)
        for name, a in zip(f.ORDER, expected):
            cdb, n = t.make_cdb(name)
            self.assertEqual((cdb, n), (bytes.fromhex(f'df1000000100{a:04x}000000fd'), 1))
            for v in range(256):
                b = bytes([v]); r = t.decoded_response(name, b)
                self.assertEqual(f.validate(name, dict(scsi_status=0, captured_length=1, driver_transfer_length=1, response=r)), r)
        with self.assertRaises(ValueError): t.make_cdb('fg_ffff')

    def test_invalid_response(self):
        name = f.ORDER[0]
        r = f.decode(name, b'\x11'); q = dict(scsi_status=0,captured_length=1,driver_transfer_length=1,response=r)
        for k, v in [('scsi_status',2),('captured_length',0),('driver_transfer_length',2),('response',None)]:
            self.assertIsNone(f.validate(name, {**q,k:v}))
        for k,v in [('address','7058'),('length',0),('layout_ok',False),('raw_hex','ZZ'),('raw_hex','1 '),('raw_hex','0102')]:
            self.assertIsNone(f.validate(name,{**q,'response':{**r,k:v}}))

    def simulate(self, consent='MMIO', fault=None):
        u={**old.U,'instance':'USB\\VID_152D&PID_0561\\TEST'}
        port={**old.P,'device':{**old.P['device'],'pid':'0561','bcdDevice':'0007'}}
        disk={**old.D,'ancestry':[old.D['instance'],u['instance']]}; calls=[]
        def child(req, timeout):
            if req['op']=='scan':return {'ok':True,'data':{'ports':[port],'usb':[u],'pnp_nodes':[u],'disks':[disk],'hub_errors':[],'all_ports':[]}}
            if req['op']=='hub':return {'ok':True,'data':{}}
            name=req['operation'];calls.append(name);_,n=t.make_cdb(name)
            if name in t.bulk.FIELDS:
                b=bytearray(n)
                if name==p.ORDER[0]:b[0x2c:0x30]=bytes.fromhex('152d0561')
                r=t.decoded_response(name,bytes(b))
            elif name in f.FIELDS:r=t.decoded_response(name,b'\x17')
            else:r={'layout_ok':True,'complete':True,'configured_vid':'152d','configured_pid':'0561','signature_ok':True,'chip_id':'0565','advertised_pages':['00','80','83','B0','B1','B2','C1','C3']}
            q={'captured_length':n,'driver_transfer_length':n,'scsi_status':0,'response':r,'sense':{}}
            if fault and (name,calls.count(name))==fault[:2]:
                if fault[2]=='timeout':return {'ok':False,'error':'timeout'}
                if fault[2]=='status':q['scsi_status']=2
                if fault[2]=='short':q['captured_length']=0
                if fault[2]=='identity':r['configured_pid']='0565'
            return {'ok':True,'data':q}
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)/'report.json'
            with patch.object(t,'child',child),patch('builtins.input',side_effect=['SPARE','A',consent]),patch.object(t.time,'sleep'),patch.object(t.sys,'getwindowsversion',return_value='mock',create=True),contextlib.redirect_stdout(io.StringIO()):t.run_trial(out,port_compare=True,foreground_test=True)
            report=json.loads(out.read_text());self.assertNotIn('owner_local_hex',str(report));return report,calls

    def test_consent_and_order(self):
        r,calls=self.simulate('');self.assertEqual(len(calls),39);self.assertFalse(r['foreground_authorized']);self.assertNotIn('foreground_mmio',r)
        r,calls=self.simulate();self.assertEqual(len(calls),46);self.assertEqual(calls[-7:],['xd_config_identity',*f.ORDER,'xd_config_identity']);self.assertEqual(r['state'],'complete');self.assertTrue(r['foreground_mmio']['complete']);self.assertEqual(len(r['foreground_mmio']['samples']),5)
        self.assertFalse(any(x in t.ext.FIELDS for x in calls))

    def test_stop(self):
        for fault,state in [(('xd_config_identity',2,'identity'),'stopped_foreground_pre_anchor'),((f.ORDER[2],1,'timeout'),'stopped_foreground_transport_error'),((f.ORDER[2],1,'status'),'stopped_foreground_scsi_error'),((f.ORDER[2],1,'short'),'stopped_foreground_invalid_response'),(('xd_config_identity',3,'identity'),'stopped_foreground_post_anchor')]:
            with self.subTest(fault=fault):
                r,calls=self.simulate(fault=fault);self.assertEqual(r['state'],state);self.assertFalse(r['foreground_mmio']['complete']);self.assertEqual(calls[-1],fault[0]);self.assertEqual(calls.count(fault[0]),fault[1])

if __name__=='__main__':unittest.main()
