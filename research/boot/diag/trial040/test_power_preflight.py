import contextlib, io, json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import orico_usb_trial as t
import power_preflight as p
import test_orico_usb_trial as old


def fixture(enabled=1, timer=6000, ps=True):
    b = bytearray(48)
    b[:2] = b'\x00\x2e'
    b[3] = 0x10
    b[8:10] = bytes([0x9a if ps else 0x1a, 38])
    b[11] = enabled
    b[16:20] = timer.to_bytes(4, 'big')
    return bytes(b)


class PowerPreflight(unittest.TestCase):
    def test_exact_standard_commands(self):
        for n,pc in p.PAGES.items():
            cdb,l=t.make_cdb(n)
            self.assertEqual((cdb,l),(bytes.fromhex(f'5a08{0x1a+64*pc:02x}00000000003000'),48))
        for n in ('power_write','mode_select','power_probe_4'):
            with self.assertRaises(ValueError):t.make_cdb(n)

    def test_decode_and_other_fields(self):
        n=p.ORDER[0]
        a=p.decode(n,fixture());b=p.decode(n,fixture(0));c=p.decode(n,fixture(1,6001));d=p.decode(n,fixture(ps=False))
        self.assertEqual(a['timer_raw_be32'],6000);self.assertEqual(a['standby_z_bit'],1)
        self.assertEqual(a['other_page_fields_sha256'],b['other_page_fields_sha256'])
        self.assertEqual(a['other_page_fields_sha256'],d['other_page_fields_sha256'])
        self.assertNotEqual(a['other_page_fields_sha256'],c['other_page_fields_sha256'])
        self.assertNotEqual(a['page_sha256'],b['page_sha256'])
        for i,v in ((1,0x2d),(7,1),(8,0xda),(9,37)):
            x=bytearray(fixture());x[i]=v
            self.assertFalse(p.decode(n,x)['layout_ok'])
        for x in (b'',fixture()[:-1],fixture()+b'\x00'):
            self.assertFalse(p.decode(n,x)['layout_ok'])

    def test_proposal(self):
        for enabled in (0,1):
            for change in (0,1):
                values=[fixture(enabled),fixture(change,0xffffffff),fixture(1,18000),fixture(1,6000)]
                r=p.proposal({n:p.decode(n,v) for n,v in zip(p.ORDER,values)})
                self.assertEqual(r['state'],'already_disabled' if not enabled else 'candidate_for_separate_review' if change else 'not_advertised_changeable')
                self.assertEqual(r['requested_timer_raw'],6000);self.assertFalse(r['write_performed'])
        with self.assertRaises(ValueError):p.proposal({})

    def simulate(self, fault=None, consent='SPARE'):
        u={**old.U,'instance':'USB\\VID_152D&PID_0561\\TEST'}
        port={**old.P,'device':{**old.P['device'],'pid':'0561','bcdDevice':'0007'}}
        disk={**old.D,'ancestry':[old.D['instance'],u['instance']]}; calls=[]
        a=dict(port=2,path=0,target=0,lun=0)
        def child(req, timeout):
            if req['op']=='scan':return {'ok':True,'data':{'ports':[port],'usb':[u],'pnp_nodes':[u],'disks':[disk],'hub_errors':[],'all_ports':[]}}
            if req['op']=='hub':return {'ok':True,'data':{}}
            n=req['operation'];calls.append(n);_,size=t.make_cdb(n)
            if n=='inquiry':resp={'vendor':'External','product':'USB3.0\x00\x00','revision':'0007'}
            else:
                self.assertEqual(req['expected_scsi_address'],a)
                resp=p.decode(n,fixture(1,0xffffffff if n==p.ORDER[1] else 6000))
            q={'scsi_status':0,'captured_length':size,'driver_transfer_length':size,'response':resp,'scsi_address':dict(a)}
            if fault and n==fault[0]:
                if fault[1]=='short':q['captured_length']=47
                if fault[1]=='status':q['scsi_status']=2
                if fault[1]=='timeout':return {'ok':False,'error':'timeout','fatal':True}
                if fault[1]=='address':q['scsi_address']['lun']=1
                if fault[1]=='identity':resp['revision']='0008'
            return {'ok':True,'data':q}
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)/'report.json'
            with patch.object(t,'child',child),patch('builtins.input',return_value=consent),patch.object(t.sys,'getwindowsversion',return_value='mock',create=True),contextlib.redirect_stdout(io.StringIO()):
                t.run_trial(out,port_compare=True,auto_logical=True,power_preflight=True)
            return json.loads(out.read_text()),calls

    def test_default_scope(self):
        r,calls=self.simulate();self.assertEqual(r['state'],'complete');self.assertEqual(calls,['inquiry',*p.ORDER]);self.assertTrue(r['power_preflight']['complete']);self.assertFalse(r['power_preflight']['write_performed']);self.assertNotIn('foreground_mmio',r)
        r,calls=self.simulate(consent='');self.assertEqual(calls,[]);self.assertEqual(r['state'],'cancelled')

    def test_stop_on_first_failure(self):
        for fault,state in ((('inquiry','identity'),'stopped_power_inquiry_profile_mismatch'),((p.ORDER[1],'short'),'stopped_power_invalid_response'),((p.ORDER[1],'status'),'stopped_power_scsi_error'),((p.ORDER[1],'timeout'),'stopped_power_transport_error'),((p.ORDER[1],'address'),'stopped_power_transport_error')):
            r,calls=self.simulate(fault);self.assertEqual(r['state'],state);self.assertEqual(calls[-1],fault[0]);self.assertEqual(calls.count(fault[0]),1)
            self.assertFalse(r.get('power_preflight',{}).get('complete',False))

if __name__=='__main__':unittest.main()
