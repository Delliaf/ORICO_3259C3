import contextlib, io, json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
import orico_usb_trial as t
import test_orico_usb_trial as old
import test_power_preflight as prior
import standard_batch as s
import power_preflight as p


def payload(name, flags=0x85):
    if name=='std_report_luns':return bytes.fromhex('000000100000000000000000000000000001000000000000')
    width,page,pc=s.MODE_OPS[name];h=8 if width==10 else 4
    length={1:12,8:20,10:12,26:40,28:12}[page]
    body=bytearray(length);body[:2]=bytes([0x80|page,length-2]);body[2]=flags;body[3]=flags
    if length>=12:body[8:12]=(6000).to_bytes(4,'big')
    header=bytearray(h);total=h+len(body)
    if width==10:header[:2]=(total-2).to_bytes(2,'big')
    else:header[0]=total-1
    return bytes(header+body)


class StandardBatch(unittest.TestCase):
    def test_exact_closed_requests(self):
        self.assertEqual(len(s.NEW_OPS),37)
        seen=set()
        for name,(width,page,pc) in s.MODE_OPS.items():
            cdb,n=t.make_cdb(name);code=page|(pc<<6)
            self.assertEqual((cdb,n), (bytes([0x5a,8,code,0,0,0,0,0,255,0]) if width==10 else bytes([0x1a,8,code,0,255,0]),255))
            seen.add(cdb)
        self.assertEqual(len(seen),36)
        self.assertEqual(t.make_cdb('std_report_luns'),(bytes.fromhex('a00000000000000001000000'),256))
        for name in ('std_mode10_ff_0','std_mode6_08_4','std_mode10_1a_0','std_write','std_raw','std_mode_select'):
            with self.assertRaises((ValueError,KeyError)):t.make_cdb(name)
    def test_parser_matrix(self):
        for name in s.MODE_OPS:
            width,page,pc=s.MODE_OPS[name]
            for flag in range(256):
                b=payload(name,flag);r=t.decoded_response(name,b)
                self.assertTrue(r['layout_ok']);self.assertEqual(r['page_control'],pc)
                self.assertEqual(r['page_code'],page)
                if page==8:self.assertEqual((r['wce'],r['rcd']),(bool(flag&4),bool(flag&1)))
                if page==26:self.assertEqual(r['standby_z'],bool(flag&1))
            b=payload(name)
            for i in range(len(b)):
                self.assertFalse(s.decode(name,b[:i])['layout_ok'])
            self.assertTrue(s.decode(name,b+bytes(255-len(b)))['layout_ok'])
            bad=bytearray(b);bad[8 if width==10 else 4]^=1
            self.assertFalse(s.decode(name,bytes(bad))['layout_ok'])
        b=payload('std_report_luns');self.assertEqual([x['simple_logical_lun'] for x in s.decode('std_report_luns',b)['addresses']],[0,1])
        for i in range(len(b)):self.assertFalse(s.decode('std_report_luns',b[:i])['layout_ok'])
    def test_unsupported_is_specific(self):
        for status in (0,2,8,0x28):
            for code in ('70','71','72','73'):
                for key in range(16):
                    for asc in (0,0x20,0x24,0x26):
                        for ascq in (0,1):
                            q=dict(scsi_status=status,sense=dict(response_code=code,key=key,asc=asc,ascq=ascq))
                            self.assertEqual(s.unsupported(q),status==2 and code in ('70','72') and key==5 and asc in (0x20,0x24) and ascq==0)
    def simulate(self, fault=None, consent='STANDARD', advertised=('00','80','83','B0','B1','B2','C1','C3')):
        u={**old.U,'instance':'USB\\VID_152D&PID_0561\\TEST'}
        port={**old.P,'device':{**old.P['device'],'pid':'0561','bcdDevice':'0007'}}
        disk={**old.D,'ancestry':[old.D['instance'],u['instance']]};calls=[]
        a=dict(port=2,path=0,target=0,lun=0)
        def child(req,timeout):
            if req['op']=='scan':return {'ok':True,'data':{'ports':[port],'usb':[u],'pnp_nodes':[u],'disks':[disk],'hub_errors':[],'all_ports':[]}}
            if req['op']=='hub':return {'ok':True,'data':{}}
            n=req['operation'];calls.append(n);_,size=t.make_cdb(n)
            if n=='inquiry':resp={'vendor':'External','product':'USB3.0','revision':'0007'}
            elif n in p.PAGES:resp=p.decode(n,prior.fixture(1,0xffffffff if n==p.ORDER[1] else 6000))
            elif n=='vpd_00':resp={'layout_ok':True,'complete':True,'advertised_pages':list(advertised)}
            elif n in s.NEW_OPS:resp=t.decoded_response(n,payload(n));size=len(payload(n))
            else:resp={'layout_ok':True,'complete':True}
            q={'scsi_status':0,'captured_length':size,'driver_transfer_length':size,'response':resp,'scsi_address':dict(a)}
            if fault and n==fault[0]:
                f=fault[1]
                if f=='timeout':return {'ok':False,'error':'timeout','fatal':True}
                if f=='unsupported':q.update(scsi_status=2,sense={'response_code':'70','key':5,'asc':32,'ascq':0})
                if f=='busy':q['scsi_status']=8
                if f=='bad_layout':resp['layout_ok']=False
                if f=='short':q['captured_length']=0
                if f=='address':q['scsi_address']['lun']=1
            return {'ok':True,'data':q}
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)/'report.json'
            with patch.object(t,'child',child),patch('builtins.input',side_effect=['SPARE',consent]),patch.object(t.sys,'getwindowsversion',return_value='mock',create=True),contextlib.redirect_stdout(io.StringIO()):
                t.run_trial(out,port_compare=True,auto_logical=True,power_preflight=True,standard_batch=True)
            return json.loads(out.read_text()),calls
    def test_complete_and_skip(self):
        r,calls=self.simulate();expected=['inquiry',*p.ORDER,'vpd_00',*(f'vpd_{x.lower()}' for x in s.PAGES),*s.META,*s.NEW_OPS]
        self.assertEqual(calls,expected);self.assertEqual(len(calls),51)
        self.assertTrue(r['standard_batch']['complete']);self.assertFalse(r['standard_batch']['write_performed'])
        self.assertFalse(any(x in t.ext.FIELDS or x in t.bulk.FIELDS or x in t.foreground.FIELDS for x in calls))
        r,calls=self.simulate(consent='');self.assertEqual(calls,['inquiry',*p.ORDER]);self.assertNotIn('standard_batch',r)
        r,calls=self.simulate(advertised=('00','B1'));self.assertEqual(len(calls),47);self.assertEqual(r['standard_batch']['skipped_unadvertised'],['80','83','B0','B2'])
    def test_optional_unsupported_and_stop(self):
        target=s.NEW_OPS[2]
        r,calls=self.simulate((target,'unsupported'));self.assertEqual(len(calls),51)
        self.assertEqual([x for x in r['standard_batch']['rows'] if x['state']=='unsupported_reported'],[{'operation':target,'state':'unsupported_reported'}])
        for fault,state in [('timeout','stopped_standard_transport_error'),('busy','stopped_standard_scsi_error'),('bad_layout','stopped_standard_invalid_response'),('short','stopped_standard_invalid_response'),('address','stopped_standard_transport_error')]:
            r,calls=self.simulate((target,fault));self.assertEqual(r['state'],state);self.assertEqual(calls[-1],target);self.assertFalse(r['standard_batch']['complete'])
        r,calls=self.simulate(('vpd_b1','unsupported'));self.assertEqual(r['state'],'stopped_standard_scsi_error');self.assertEqual(calls[-1],'vpd_b1')

if __name__=='__main__':unittest.main()
