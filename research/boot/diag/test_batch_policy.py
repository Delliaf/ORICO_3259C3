"""Synthetic complete-report fixture; no owner report or real device required."""
import copy
import itertools
import json
import tempfile
import unittest
from pathlib import Path
import batch_policy as b
import verify_report050 as v
from trial031 import logical_address as logical
from trial040 import power_preflight as power
from trial050 import standard_batch as std
import orico_diagnostics as workbench


def fixture(enabled=1, timer=6000, wce=True, mask=0xffffffff, lun=0):
    address=dict(port=2,path=0,target=0,lun=lun)
    pages={}
    adv=['00','80','83','B0','B1','B2']
    names=[*v.PREFIX,*(f'vpd_{p.lower()}' for p in std.PAGES),*std.META,*std.NEW_OPS]
    steps=[dict(name=n,status='ok',host_start_ns=2*i,host_end_ns=2*i+1) for i,n in enumerate(v.HOST)]
    rows=[]
    for i,name in enumerate(names,4):
        c,n=v.expect(name)
        q=dict(operation=name,scsi_address=dict(address),cdb_hex=c,requested=n,
               captured_length=n,driver_transfer_length=n,duration_ms=0.3,scsi_status=0,sense={})
        p=dict(length=n,layout_ok=True)
        if name in ('inquiry','inquiry_full'):
            p.update(vendor='External',product='USB3.0',revision='0007')
        elif name in power.PAGES:
            pc=power.PAGES[name];data=bytearray(48);data[:2]=b'\0\x2e';data[8:10]=b'\x9a\x26'
            data[11]=(enabled,1,1,1)[pc];data[16:20]=(timer,mask,18000,6000)[pc].to_bytes(4,'big')
            p=power.decode(name,bytes(data));pages[name]=copy.deepcopy(p)
        elif name.startswith('vpd_'):
            p.update(page=name[4:].upper(),complete=True,declared_length=n)
            if name=='vpd_00':p.update(advertised_pages=adv,declared_length=4+len(adv))
            if name in ('vpd_b1','vpd_b2'):
                data=bytearray(n);data[1]=int(name[4:],16);data[2:4]=(n-4).to_bytes(2,'big')
                if name=='vpd_b1':data[4:6]=b'\0\1';p['reported_rotation_rate']=1
                else:data[5]=128;p['reported_lbpu']=True
                p['raw_hex']=data.hex()
        elif name=='capacity_10':
            p.update(last_lba=0xffffffff,logical_block_bytes=512,capacity_saturated=True)
        elif name=='capacity_16':
            p.update(last_lba=7814037167,logical_block_bytes=512,capacity_saturated=False,reported_capacity_bytes=4000787030016,lbpm_e=False,lbprz=False,physical_block_exponent=0)
        elif name in std.MODE_OPS:
            width,page,pc=std.MODE_OPS[name]
            if page in (1,28):
                q.update(scsi_status=2,sense=dict(response_code='70',key=5,asc=36,ascq=0),duration_ms=2001.0);p=None
            else:
                plen={8:20,10:12,26:40}[page];h=8 if width==10 else 4
                p.update(page_code=page,page_control=pc,page_length=plen,declared_length=h+plen,saveable_reported=True,header_write_protected=False)
                if page==8:p.update(wce=(wce,True,True,True)[pc],rcd=False)
                elif page==10:p.update(control_flags_byte2=0)
                else:p.update(standby_z=bool((enabled,1,1,1)[pc]),timer_raw_be32=(timer,mask,18000,6000)[pc])
        elif name=='std_report_luns':p.update(declared_length=16,addresses=[dict(address_method=0,simple_logical_lun=lun)],physical_mapping_proven=False)
        if p is not None:q['response']=p
        status='scsi_good' if q['scsi_status']==0 else 'scsi_status_nonzero'
        steps.append(dict(name='step',status=status,host_start_ns=2*i,host_end_ns=2*i+1,result=q))
        if i>=9:rows.append(dict(operation=name,state='good' if not q['scsi_status'] else 'unsupported_reported'))
    return dict(schema='orico.usb.trial.v1',version='0.5.0',profile_baseline_sha256=v.BASE,
        state='complete',trial_mode='standard_metadata_batch',owner_confirmed_expendable_single_disk=True,
        standard_batch_authorized=True,bay_owner_label=None,logical_device=logical.summary(address),steps=steps,
        target=dict(usb_device_descriptor=dict(vid='152D',pid='0561',bcdDevice='0007'),usb_service='UASPStor',storage_interfaces=[{}]),
        power_preflight=dict(schema='orico.diag.power_preflight.v1',complete=True,write_performed=False,physical_effects_proven=False,pages=pages,proposal=power.proposal(pages)),
        standard_batch=dict(schema='orico.diag.standard_batch.v1',complete=True,write_performed=False,rows=rows,skipped_unadvertised=[]))


def response(obj,name):
    return next(s['result']['response'] for s in obj['steps'][4:] if s['result']['operation']==name)


class BatchPolicy(unittest.TestCase):
    def test_selected(self):
        for enabled,wce,mask in itertools.product((0,1),(False,True),(0,1,0xffff,0xffffffff)):
            r=b.summarize(fixture(enabled,wce=wce,mask=mask))
            self.assertEqual((r['good'],r['rejected']),(35,16))
            self.assertEqual(r['selected']['current']['standby_z'],bool(enabled))
            self.assertEqual(r['selected']['current']['wce'],wce)
            self.assertEqual(r['changeability']['standby_timer_raw'],'zero_mask_reported' if not mask else 'full_mask_reported' if mask==0xffffffff else 'partial_mask_reported')
            self.assertEqual(r['selected']['changeable']['meaning'],'changeability_mask')
            self.assertFalse(r['persistence_proven'])
            self.assertFalse(r['setting_write_authorized'])
    def test_width_disagreement(self):
        r=fixture()
        response(r,'std_mode6_08_1')['wce']=False
        response(r,'std_mode6_1a_0')['standby_z']=False
        x=b.summarize(r)
        self.assertIsNone(x['selected']['changeable']['wce'])
        self.assertIsNone(x['selected']['current']['standby_z'])
        self.assertEqual(x['changeability']['wce'],'unresolved')
        self.assertEqual(len(x['selected_width_disagreements']),2)
        self.assertTrue(b.compare(fixture(),r)['unresolved_comparisons'])
    def test_compare(self):
        a,before=fixture(),fixture()
        x=b.compare(a,before)
        self.assertEqual(x['reported_changes'],[])
        self.assertFalse(x['same_device_attested'])
        self.assertFalse(x['full_page_equality_proven'])
        x=b.compare(a,fixture(enabled=0,wce=False,timer=0))
        self.assertEqual({r['field'] for r in x['reported_changes']},{'standby_z','standby_timer_raw','wce'})
        self.assertTrue(all(r['page_control']=='current' for r in x['reported_changes']))
        self.assertFalse(x['persistence_proven'])
        self.assertFalse(b.compare(a,fixture(lun=1))['logical_address_equal'])
    def test_reject(self):
        a=fixture()
        for key,value in [('state','stopped'),('standard_batch_authorized',False),('version','0.4.0')]:
            x=copy.deepcopy(a);x[key]=value
            with self.assertRaises(ValueError):b.summarize(x)
        x=copy.deepcopy(a);x['steps'].pop()
        with self.assertRaises(ValueError):b.summarize(x)
        x=copy.deepcopy(a);x['power_preflight']['proposal']['write_performed']=True
        with self.assertRaises(ValueError):b.summarize(x)
    def test_workbench(self):
        with tempfile.TemporaryDirectory() as td:
            a=Path(td)/'a.json';q=Path(td)/'b.json';r=fixture();r['private']='PRIVATE_SENTINEL';a.write_text(json.dumps(r));q.write_text(json.dumps(fixture(wce=False)))
            x=workbench.analyze('batch',a)
            self.assertEqual(x['analysis']['scsi_queries'],51)
            self.assertNotIn('PRIVATE_SENTINEL',json.dumps(x))
            self.assertEqual(workbench.analyze('batch',a,catalog=q)['analysis']['reported_changes'],[{'page_control':'current','field':'wce','before':True,'after':False}])
            with self.assertRaises(ValueError):workbench.analyze('batch',a,spans=q)
            self.assertEqual(x['live_transport'],'blocked')

if __name__=='__main__':unittest.main()
