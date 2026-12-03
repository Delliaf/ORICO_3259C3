"""Bounded standard SCSI metadata test suite. No writes or arbitrary requests."""
PAGE_CODES=(1,8,10,26,28)
# Only standard documented MODE SENSE pages. 10-byte power uses prior exact preflight.
MODE_OPS={f'std_mode{width}_{page:02x}_{pc}':(width,page,pc)
          for width in (10,6) for page in PAGE_CODES for pc in range(4)
          if not (width==10 and page==26)}
NEW_OPS=tuple(MODE_OPS)+('std_report_luns',)
META=('inquiry_full','capacity_10','capacity_16')
PAGES=('80','83','B0','B1','B2')


def command(name):
    if name=='std_report_luns':
        return bytes.fromhex('a00000000000000001000000'),256
    width,page,pc=MODE_OPS[name]
    code=page|(pc<<6)
    if width==10:return bytes([0x5a,8,code,0,0,0,0,0,255,0]),255
    return bytes([0x1a,8,code,0,255,0]),255


def decode(name,b):
    r={'length':len(b),'layout_ok':False}
    if name=='std_report_luns':
        if len(b)<8:return r
        n=int.from_bytes(b[:4],'big')
        if n%8 or n+8>len(b):return r
        entries=[]
        for i in range(8,8+n,8):
            v=b[i:i+8];method=v[0]>>6
            lun=(v[1] if method==0 and v[0]==0 else ((v[0]&63)<<8)|v[1] if method==1 else None)
            if any(v[2:]):lun=None
            entries.append({'address_method':method,'simple_logical_lun':lun})
        r.update(layout_ok=True,declared_length=n+8,addresses=entries,physical_mapping_proven=False)
        return r
    width,page,pc=MODE_OPS[name];h=8 if width==10 else 4
    if len(b)<h:return r
    total=int.from_bytes(b[:2],'big')+2 if width==10 else b[0]+1
    bd=int.from_bytes(b[6:8],'big') if width==10 else b[3]
    # DBD requested; refuse unexpected descriptors or compound page responses.
    if bd or total<h+2 or total>len(b):return r
    p=b[h:total]
    if p[0]&0x7f!=page or p[1]+2!=len(p):return r
    if page==1 and len(p)<4 or page in (8,10) and len(p)<3 or page in (26,28) and len(p)<12:return r
    r.update(layout_ok=True,declared_length=total,page_code=page,page_control=pc,
             page_length=len(p),saveable_reported=bool(p[0]&128),
             header_write_protected=bool(b[3 if width==10 else 2]&128))
    if page==1:r.update(awre=bool(p[2]&128),arre=bool(p[2]&64),read_retry_count=p[3])
    elif page==8:r.update(wce=bool(p[2]&4),rcd=bool(p[2]&1))
    elif page==10:r.update(control_flags_byte2=p[2])
    elif page==26:r.update(standby_z=bool(p[3]&1),timer_raw_be32=int.from_bytes(p[8:12],'big'))
    elif page==28:r.update(dexcpt=bool(p[2]&8),mrie=p[3]&15,
                           interval_timer_raw=int.from_bytes(p[4:8],'big'),report_count=int.from_bytes(p[8:12],'big'))
    return r


def unsupported(q):
    s=q.get('sense',{})
    return q.get('scsi_status')==2 and s.get('response_code') in ('70','72') and s.get('key')==5 and s.get('asc') in (0x20,0x24) and s.get('ascq')==0


def capture(scsi,report,save):
    rec=report['standard_batch']={'schema':'orico.diag.standard_batch.v1','complete':False,
        'write_performed':False,'rows':[],'skipped_unadvertised':[],'new_scope':'standard metadata only'}
    save()
    def one(name,optional=False):
        result=scsi(name)
        if not result.get('ok'):return 'stopped_standard_transport_error',None
        q=result['data'];status=q.get('scsi_status')
        if optional and unsupported(q):
            rec['rows'].append({'operation':name,'state':'unsupported_reported'});save();return None,None
        if status!=0:return 'stopped_standard_scsi_error',None
        r=q.get('response',{})
        if (type(q.get('captured_length')) is not int or q['captured_length']<=0 or
            q.get('driver_transfer_length')!=q['captured_length'] or r.get('layout_ok') is not True or
            (name.startswith('vpd_') and r.get('complete') is not True)):
            return 'stopped_standard_invalid_response',None
        rec['rows'].append({'operation':name,'state':'good'});save();return None,r
    err,advert=one('vpd_00')
    if err:return err
    pages=advert.get('advertised_pages',[])
    if not isinstance(pages,list) or not all(isinstance(p,str) for p in pages):return 'stopped_standard_invalid_response'
    rec['skipped_unadvertised']=[p for p in PAGES if p not in pages];save()
    for name in [*(f'vpd_{p.lower()}' for p in PAGES if p in pages),*META]:
        err,_=one(name)
        if err:return err
    for name in NEW_OPS:
        err,_=one(name,optional=True)
        if err:return err
    rec['complete']=True;save();return 'complete'
